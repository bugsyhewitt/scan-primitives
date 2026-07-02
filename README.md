# scan-primitives

**Status:** spec'd, not yet built — prerequisite shared library for the web-tier tools.

A scope-aware, rate-limited, proxy-capable HTTP client wrapper over `httpx` for the necromancer suite, plus the scope-matching engine it enforces. Centralizes the safety-critical scope-enforcement logic currently copy-pasted across tools (enshroud, covenant) into one audited, tested place.

**Consumers (planned):** wraith (all traffic), doppelganger + reaper (baseline/auth traffic only — their attack engines are raw by necessity). Future adopters: enshroud, covenant (migrate off their local `scope.py`).

See `SPEC.md` for the build contract, public API, and the pinned Finding-schema appendix.

> **Do not build the consuming tools until this lib exists** — the operator selected Option C (extract this lib first).
