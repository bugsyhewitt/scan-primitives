# scan-primitives

The safety-critical shared library for the [necromancer suite](https://github.com/bugsyhewitt)
of offensive-security tools: a **scope engine** and a **scope-enforcing,
rate-limited, proxy-capable async HTTP client** built on [`httpx`](https://www.python-httpx.org/).

Scope enforcement is safety-critical for authorized testing — a bug means
reaching an **out-of-scope target**, which is real-world harm and the cardinal
sin of an engagement. That logic used to be copy-pasted (enshroud `scope.py`,
covenant `scope.py`) with no shared tests. This library centralizes it in one
audited place with one test suite. See `SPEC.md` for the full build contract.

## Install

```bash
pip install "scan-primitives @ git+https://github.com/bugsyhewitt/scan-primitives"
```

Requires Python `>=3.10`. SOCKS proxy support requires the httpx extra:
`pip install "httpx[socks]"`.

## Scope file format

One authorized host or CIDR per line. `#` comments (whole-line and inline) and
blank lines are ignored.

```
# authorized targets for this engagement
example.com            # a host AND every subdomain of it
api.internal.example   # a single, specific subdomain
192.0.2.0/24           # an IPv4 network
198.51.100.7           # a single IPv4 host (treated as /32)
2001:db8::/32          # an IPv6 network
::1                    # a single IPv6 host (treated as /128)
```

**Matching rules**

- **hostname / subdomain** — a target matches a hostname entry when it equals
  the entry or is a subdomain of it (`api.example.com` matches `example.com`).
  Case-insensitive; a trailing dot is ignored. Listing a subdomain does **not**
  authorize its parent.
- **IPv4 / IPv6 / CIDR** — an IP-literal target matches an IP/CIDR entry via
  `ipaddress` network membership.
- **No DNS, ever.** The engine performs zero network I/O, so a scope check can
  run *before* any socket is opened and cannot be fooled by DNS rebinding. A
  hostname target is matched only against hostname entries; to authorize a host
  by address, list its address (or CIDR) explicitly.

A scope with no valid entries is **fail-closed**: it denies every target.

## Usage

```python
import asyncio
from scan_primitives import load_scope, ScanClient, OutOfScopeError

async def main():
    scope = load_scope("scope.txt")

    # scope-enforced, throttled to 5 req/s, routed through Caido/Burp
    async with ScanClient(scope, rate_limit=5.0, proxy="http://127.0.0.1:8080") as client:
        resp = await client.get("https://example.com/robots.txt")
        print(resp.status_code)

        # Out-of-scope targets raise BEFORE any socket is opened — no egress.
        try:
            await client.get("https://not-in-scope.example.net/")
        except OutOfScopeError as exc:
            print("blocked:", exc)

        # Every dispatched request is recorded (method, URL, headers) for evidence.
        for rec in client.requests:
            print(rec.method, rec.url)

asyncio.run(main())
```

You can also check scope directly:

```python
from scan_primitives import Scope

scope = Scope.from_entries(["example.com", "203.0.113.0/24"])
scope.contains("api.example.com")          # True
scope.contains("203.0.113.9")              # True
"evil.net" in scope                        # False
scope.assert_in_scope("https://evil.net/") # raises OutOfScopeError
```

## API reference

**Scope engine** (`scan_primitives.scope`)

| Symbol | Description |
|---|---|
| `load_scope(path) -> Scope` | Parse a scope file (one host/CIDR per line; `#` comments and blanks ignored). |
| `Scope.from_entries(entries) -> Scope` | Build a `Scope` from an iterable of entry strings. |
| `Scope.contains(target: str) -> bool` | `True` if `target` (hostname, subdomain, IPv4/IPv6, or full URL) is in scope. |
| `Scope.assert_in_scope(target: str) -> None` | Raise `OutOfScopeError` if `target` is not in scope. |
| `OutOfScopeError` | Exception raised for an out-of-scope target. |

`Scope` also supports `target in scope` and `len(scope)`.

**Client** (`scan_primitives.client`)

| Symbol | Description |
|---|---|
| `ScanClient(scope, *, rate_limit=None, proxy=None, timeout=10.0)` | Async `httpx`-backed client that enforces scope before every request. |
| `await client.request(method, url, **kwargs)` | Scope-checked, rate-limited request; returns an `httpx.Response`. |
| `await client.get(url, **kwargs)` / `post(...)` | Convenience wrappers. |
| `client.requests: list[RecordedRequest]` | Every dispatched request (method, URL, headers). |
| `await client.aclose()` / `async with client:` | Close the underlying httpx client. |
| `RecordedRequest(method, url, headers)` | Recorded-request dataclass. |

The client enforces `scope.assert_in_scope(url)` **before every request**;
applies an optional shared token-bucket rate limiter (`N` requests at `R`
req/s take `>= (N-1)/R` seconds); and forwards an optional `proxy` to httpx.

**Security (R5 — untrusted input):** response bodies fetched by the client are
untrusted data. They are returned to the caller verbatim and are never
evaluated, executed, or passed to a shell or LLM tool call by this library.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

pytest -m "not ship_gate"   # fast scope + client tests (no network)
pytest                      # full suite, incl. the ship-gate (builds a wheel; needs network)
```

## Consumers

Built **before** and depended on by the web-tier tools: **wraith** (all
traffic), **doppelganger** and **reaper** (their baseline/auth traffic only —
their attack engines are raw by necessity). Future adopters **enshroud** and
**covenant** migrate off their local `scope.py` onto this library.

## License

MIT — see [LICENSE](LICENSE).
