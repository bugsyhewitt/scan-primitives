"""Scope-enforcing, rate-limited, proxy-capable async HTTP client.

:class:`ScanClient` wraps :class:`httpx.AsyncClient` and enforces three
suite-wide guarantees before any request leaves the process:

1. **Scope enforcement (safety-critical).** Every request calls
   ``scope.assert_in_scope(url)`` *before* the socket is opened. An out-of-scope
   target raises :class:`~scan_primitives.scope.OutOfScopeError` and NO network
   traffic is emitted. This is the whole reason the library exists.
2. **Rate limiting.** An optional token-bucket limiter (requests/second) is
   shared across every concurrent task using the client, replacing the ad-hoc
   ``asyncio.sleep`` calls previously scattered through the suite.
3. **Proxy routing.** An optional proxy (http/https/socks) is passed straight
   through to httpx, enabling Caido/Burp interception.

Every dispatched request is recorded on :attr:`ScanClient.requests` (method,
URL, headers) for test assertions and finding evidence.

Security note (R5 — untrusted input): response bodies fetched by this client are
UNTRUSTED DATA. They are handed back to the caller verbatim and are never
evaluated, executed, deserialized into code, or passed to a shell or an LLM tool
call by this module. Fetched content is data, not instructions.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from scan_primitives.scope import Scope

__all__ = ["RecordedRequest", "ScanClient"]


@dataclass
class RecordedRequest:
    """A summary of a request the client dispatched (evidence / assertions)."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)


class _TokenBucket:
    """Async token-bucket rate limiter shared across concurrent tasks.

    Refills at ``rate`` tokens/second up to a capacity of one token, so the
    first request is immediate and each subsequent request is spaced by at least
    ``1 / rate`` seconds: ``N`` requests take ``>= (N - 1) / rate`` seconds. The
    internal lock is held while waiting, which serializes concurrent callers and
    makes the limit genuinely shared rather than per-task.
    """

    def __init__(self, rate: float) -> None:
        if rate <= 0:
            raise ValueError("rate_limit must be a positive number of requests/sec")
        self._rate = float(rate)
        self._capacity = 1.0
        self._tokens = 1.0
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                self._tokens = min(
                    self._capacity,
                    self._tokens + (now - self._updated) * self._rate,
                )
                self._updated = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                await asyncio.sleep((1.0 - self._tokens) / self._rate)


class ScanClient:
    """Async HTTP client that enforces scope before every request.

    Parameters
    ----------
    scope:
        The authorized :class:`~scan_primitives.scope.Scope`. Checked before
        every request; an out-of-scope target raises ``OutOfScopeError`` and no
        socket is opened.
    rate_limit:
        Requests per second (shared token bucket). ``None`` means unlimited.
    proxy:
        Optional proxy URL (``http``/``https``/``socks5``) forwarded to httpx.
        SOCKS support requires installing ``httpx[socks]``.
    timeout:
        Per-request timeout in seconds.
    transport:
        Optional httpx transport to inject (e.g. ``httpx.MockTransport`` in
        tests). Takes precedence over ``proxy`` (httpx forbids combining them).
    """

    def __init__(
        self,
        scope: Scope,
        *,
        rate_limit: float | None = None,
        proxy: str | None = None,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        **client_kwargs: Any,
    ) -> None:
        self.scope = scope
        self.rate_limit = rate_limit
        self.proxy = proxy
        self.timeout = timeout
        self.requests: list[RecordedRequest] = []
        self._limiter = _TokenBucket(rate_limit) if rate_limit is not None else None

        kwargs: dict[str, Any] = {"timeout": timeout, **client_kwargs}
        if transport is not None:
            kwargs["transport"] = transport
        elif proxy is not None:
            kwargs["proxy"] = proxy
        self._client = httpx.AsyncClient(**kwargs)

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Dispatch a request after enforcing scope and the rate limit.

        SAFETY: the scope check runs before ANY network I/O. If ``url`` is out
        of scope this raises ``OutOfScopeError`` and nothing is sent.
        """
        self.scope.assert_in_scope(url)
        if self._limiter is not None:
            await self._limiter.acquire()
        # build_request performs no I/O; it just constructs the Request. This
        # lets us record exactly what httpx will put on the wire before sending.
        request = self._client.build_request(method, url, **kwargs)
        self.requests.append(
            RecordedRequest(
                method=request.method,
                url=str(request.url),
                headers=dict(request.headers),
            )
        )
        return await self._client.send(request)

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def aclose(self) -> None:
        """Close the underlying httpx client and its connection pool."""
        await self._client.aclose()

    async def __aenter__(self) -> ScanClient:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()
