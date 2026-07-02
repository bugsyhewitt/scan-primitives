# scan-primitives — Shared Library Spec (DRAFT, pending operator sign-off)

**Status:** prerequisite shared lib — **build BEFORE wraith / doppelganger / reaper**
**Decision origin:** operator-selected Option C (2026-07-02) — extract the safety-critical HTTP/scope/rate-limit primitive into one audited lib rather than copy-paste it across three offensive tools.
**Language:** Python (recommend `>=3.10` for broad reuse, matching `h1-reporter`; consumers are `>=3.13` so either works)
**Repo:** github.com/bugsyhewitt/scan-primitives (shared lib; NOT one of the 20 tools, NOT in the roster/priority_order)

> **Why this lib exists:** scope enforcement is safety-critical for offensive tooling — a bug means testing an **out-of-scope target**, which is real-world harm and the cardinal sin of authorized engagements. Today that logic is copy-pasted (enshroud `scope.py`, covenant `scope.py`) with no shared tests. This lib centralizes it in one place with one test suite. Bonus: enshroud and covenant can migrate onto it later, deleting their duplicates.

---

## Scope (what this lib IS)

A scope-aware, rate-limited, proxy-capable HTTP client wrapper over **`httpx`** (the suite standard), plus the scope-matching engine it enforces.

### Public API (proposed contract)

**Scope engine** (consolidates enshroud `_host_in_scope` + covenant `assert_in_scope`/`assert_org_in_scope`):
- `load_scope(path) -> Scope` — parse a scope file: one host / CIDR per line, `#` comments, blank lines ignored.
- `Scope.contains(target: str) -> bool` — accepts hostname, subdomain, IPv4/IPv6, or full URL; matches against hosts/subdomains/IPs/CIDRs.
- `Scope.assert_in_scope(target: str) -> None` — raises `OutOfScopeError` if not in scope.

**Client:**
- `ScanClient(scope: Scope, *, rate_limit: float | None = None, proxy: str | None = None, timeout: float = 10.0)` — async `httpx`-backed client.
  - **Enforces `scope.assert_in_scope()` before every request** (the whole point — egress to an out-of-scope host must raise, not send).
  - Token-bucket rate limiter (requests/sec) shared across concurrent tasks (replaces ad-hoc `asyncio.sleep`).
  - Optional proxy (http/https/socks) — enables Caido/Burp routing, which no suite tool has today.
  - Records each request (method, URL, headers) for test assertions and finding evidence.
- Provide an async API (matches enshroud); a thin sync wrapper is acceptable.

### Out of scope (what this lib is NOT)

- **Raw-socket / raw-frame sending.** doppelganger (byte-exact HTTP/1.1 probes) and reaper (HTTP/2 single-packet burst) own their raw engines — `scan-primitives` cannot and must not try to carry those. It serves their **baseline/auth/well-formed** traffic only.
- **The finding schema.** Deferred to a future `web-finding-schema` lib (Option C). See the pinned contract appendix below, which lives here **temporarily** so all three tools share one source of truth until extraction.

---

## Testability

- Scope matching: table-driven unit tests — exact host, subdomain, out-of-scope sibling, IPv4, IPv6, CIDR membership/non-membership, URL-vs-host inputs, malformed lines.
- **Scope enforcement blocks egress:** a `ScanClient` request to an out-of-scope host must raise `OutOfScopeError` **before** any socket is opened (assert with `pytest-socket` / a mock transport — no real request emitted).
- Rate limiter: timing test that N requests at `rate_limit=R` take `>= (N-1)/R` seconds.
- Proxy: assert the proxy is passed through to the underlying `httpx` transport.
- Ship `tests/test_wheel_ship_gate.py` (`ship_gate` marker), like every suite package.

## Conventions

setuptools src-layout, `pyproject.toml`, `version 0.1.0`, MIT · pytest `testpaths=["tests"]` · consumed by tools via the git-URL pattern: `"scan-primitives @ git+https://github.com/bugsyhewitt/scan-primitives"`.

---

## Appendix — Pinned Finding contract (temporary home until `web-finding-schema` is extracted)

All three new tools implement their own `Finding` to **this exact shape** so the later lib-extraction is a move, not a rewrite. Severity casing is **lowercase** to match the real `h1-reporter` taxonomy.

```
Finding:
  id: str                      # stable per finding
  tool: str                    # "wraith" | "doppelganger" | "reaper"
  title: str
  severity: "info"|"low"|"medium"|"high"|"critical"   # h1-reporter taxonomy
  confidence: "low"|"medium"|"high"
  target: str                  # URL / host
  vector: str                  # injection point / technique — e.g. "query:url", "CL.TE", "single-packet:/redeem"
  variant: str | None          # payload / mutator variant
  cwe_id: int | None           # SSRF=918, request smuggling=444, race condition=362
  evidence: dict               # request summary/bytes + response signature; reaper: baseline-vs-burst diff
  oob_proof: str | None        # DNS/HTTP callback token evidence (wraith)
  references: list[str]
  created_at: str              # ISO-8601
```

**Adapters each tool ships (to the pinned contract):**
- `to_sarif(findings) -> dict` — SARIF **2.1.0**: `severity`→`level` (`critical|high`→error, `medium`→warning, `low|info`→note) + a 0–100 `rank`; `ruleId = "<tool>/<vector-class>"`; `partialFingerprints` from `id`; `result.locations` from `target`. (Follow ferryman/autopsy/ossuary's existing 2.1.0 structure.)
- `to_h1(finding) -> h1_reporter.Finding` — map to `h1_reporter.Finding(title, severity, description, reproduction_steps, business_impact, evidence)`; render with `h1_reporter.render_h1md`. **Adopt `h1-reporter`** (be the 2nd real adopter after ferryman) rather than hand-rolling markdown.

CWE anchors: **SSRF = CWE-918**, **HTTP request smuggling = CWE-444**, **race condition = CWE-362**.
