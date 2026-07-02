"""ScanClient tests: scope enforcement (no egress), recording, rate limit, proxy.

Async coroutines are driven with ``asyncio.run`` inside plain sync test
functions, so the suite needs no pytest-asyncio plugin. HTTP is mocked with
``httpx.MockTransport`` (built into httpx) so no real network traffic occurs.
"""
from __future__ import annotations

import asyncio
import time

import httpx
import pytest

import scan_primitives.client as client_mod
from scan_primitives import OutOfScopeError, ScanClient, Scope

try:  # respx is used for a second, idiomatic "no egress" proof.
    import respx  # noqa: F401

    HAS_RESPX = True
except ImportError:  # pragma: no cover
    HAS_RESPX = False


def _scope() -> Scope:
    return Scope.from_entries(["example.com", "203.0.113.0/24"])


def _ok_handler(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="ok")


def test_out_of_scope_emits_no_request() -> None:
    """An out-of-scope target raises before any socket opens; transport untouched."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200)

    client = ScanClient(_scope(), transport=httpx.MockTransport(handler))

    async def run() -> None:
        try:
            with pytest.raises(OutOfScopeError):
                await client.get("https://out-of-scope.example.org/")
        finally:
            await client.aclose()

    asyncio.run(run())
    assert calls == []            # the transport handler was never invoked -> no egress
    assert client.requests == []  # nothing was recorded


def test_in_scope_request_is_recorded() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="ok")

    client = ScanClient(_scope(), transport=httpx.MockTransport(handler))

    async def run() -> httpx.Response:
        try:
            return await client.get(
                "https://example.com/path", headers={"X-Test": "1"}
            )
        finally:
            await client.aclose()

    resp = asyncio.run(run())
    assert resp.status_code == 200
    assert len(seen) == 1
    assert len(client.requests) == 1
    rec = client.requests[0]
    assert rec.method == "GET"
    assert rec.url == "https://example.com/path"
    # httpx lower-cases header names; our custom header is recorded.
    assert rec.headers.get("x-test") == "1"
    assert rec.headers.get("host") == "example.com"


def test_post_is_recorded_and_dispatched() -> None:
    client = ScanClient(_scope(), transport=httpx.MockTransport(_ok_handler))

    async def run() -> httpx.Response:
        try:
            return await client.post("https://example.com/submit", json={"a": 1})
        finally:
            await client.aclose()

    resp = asyncio.run(run())
    assert resp.status_code == 200
    assert client.requests[0].method == "POST"
    assert client.requests[0].url == "https://example.com/submit"


def test_rate_limit_spaces_sequential_requests() -> None:
    """N requests at rate R take >= (N-1)/R seconds (SPEC timing guarantee)."""
    rate = 10.0
    n = 5
    client = ScanClient(
        _scope(), rate_limit=rate, transport=httpx.MockTransport(_ok_handler)
    )

    async def run() -> None:
        try:
            for _ in range(n):
                await client.get("https://example.com/")
        finally:
            await client.aclose()

    start = time.monotonic()
    asyncio.run(run())
    elapsed = time.monotonic() - start

    assert elapsed >= (n - 1) / rate  # >= 0.4s
    assert len(client.requests) == n


def test_rate_limit_is_shared_across_concurrent_tasks() -> None:
    """A single bucket throttles concurrent tasks, not just sequential ones."""
    rate = 10.0
    n = 5
    client = ScanClient(
        _scope(), rate_limit=rate, transport=httpx.MockTransport(_ok_handler)
    )

    async def run() -> None:
        try:
            await asyncio.gather(
                *(client.get("https://example.com/") for _ in range(n))
            )
        finally:
            await client.aclose()

    start = time.monotonic()
    asyncio.run(run())
    elapsed = time.monotonic() - start

    assert elapsed >= (n - 1) / rate
    assert len(client.requests) == n


def test_no_rate_limit_by_default_is_fast() -> None:
    client = ScanClient(_scope(), transport=httpx.MockTransport(_ok_handler))

    async def run() -> None:
        try:
            for _ in range(10):
                await client.get("https://example.com/")
        finally:
            await client.aclose()

    start = time.monotonic()
    asyncio.run(run())
    assert (time.monotonic() - start) < 1.0  # generous: no throttling applied


def test_proxy_passed_through_to_httpx(monkeypatch) -> None:
    """The proxy argument is forwarded to the underlying httpx.AsyncClient."""
    captured: dict[str, object] = {}
    real_cls = httpx.AsyncClient

    def spy(*args: object, **kwargs: object) -> httpx.AsyncClient:
        captured.update(kwargs)
        return real_cls(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(client_mod.httpx, "AsyncClient", spy)

    proxy = "http://127.0.0.1:8080"
    client = ScanClient(_scope(), proxy=proxy)
    try:
        assert client.proxy == proxy
        assert captured.get("proxy") == proxy
    finally:
        asyncio.run(client.aclose())


def test_async_context_manager_closes() -> None:
    async def run() -> None:
        async with ScanClient(
            _scope(), transport=httpx.MockTransport(_ok_handler)
        ) as client:
            resp = await client.get("https://example.com/")
            assert resp.status_code == 200
        # after exit the client is closed
        assert client._client.is_closed

    asyncio.run(run())


def test_invalid_rate_limit_rejected() -> None:
    with pytest.raises(ValueError):
        ScanClient(_scope(), rate_limit=0)
    with pytest.raises(ValueError):
        ScanClient(_scope(), rate_limit=-5.0)


@pytest.mark.skipif(not HAS_RESPX, reason="respx not installed")
def test_out_of_scope_no_egress_respx() -> None:
    """Idiomatic second proof: respx records zero HTTP calls for an out-of-scope target."""
    import respx

    with respx.mock:
        client = ScanClient(_scope())  # default transport; respx intercepts it

        async def run() -> None:
            try:
                with pytest.raises(OutOfScopeError):
                    await client.get("https://out-of-scope.example.org/")
            finally:
                await client.aclose()

        asyncio.run(run())
        assert respx.calls.call_count == 0
