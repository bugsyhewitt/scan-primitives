"""scan-primitives: scope engine + scope-enforcing HTTP client for the suite.

The safety-critical primitive shared by the web-tier offensive tools. It
provides:

* a scope engine (:func:`load_scope`, :class:`Scope`, :class:`OutOfScopeError`)
  that matches hostnames, subdomains, IPv4/IPv6 addresses and CIDR networks with
  zero network I/O, and
* :class:`ScanClient`, an async ``httpx``-backed client that enforces the scope
  before every request, rate-limits with a shared token bucket, and can route
  through a proxy.

See ``README.md`` for usage and ``SPEC.md`` for the build contract.
"""

from __future__ import annotations

from scan_primitives.client import RecordedRequest, ScanClient
from scan_primitives.scope import OutOfScopeError, Scope, load_scope

__all__ = [
    "load_scope",
    "Scope",
    "ScanClient",
    "OutOfScopeError",
    "RecordedRequest",
]
__version__ = "0.1.0"
