"""Scope engine for the necromancer suite — the safety-critical guardrail.

Offensive tooling MUST NOT touch a target outside the authorized engagement:
reaching an out-of-scope host is real-world harm and the cardinal sin of an
authorized test. This module centralizes the scope-matching logic that was
previously copy-pasted into ``enshroud`` and ``covenant`` so there is one
audited implementation with one shared test suite.

A scope file lists one authorized host or CIDR per line::

    # comments and blank lines are ignored
    example.com            # a host AND every subdomain of it
    api.internal.example   # a single, specific subdomain
    192.0.2.0/24           # an IPv4 network
    198.51.100.7           # a single IPv4 host (treated as /32)
    2001:db8::/32          # an IPv6 network
    ::1                    # a single IPv6 host (treated as /128)

Matching rules (the consolidated best-of union of enshroud + covenant):

* **hostname / subdomain** — a target host matches a hostname entry when it is
  equal to the entry or is a subdomain of it (``api.example.com`` matches the
  entry ``example.com``). Matching is case-insensitive and ignores a trailing
  dot. Listing a subdomain does NOT authorize its parent.
* **IPv4 / IPv6 / CIDR** — an IP-literal target matches an IP/CIDR entry via
  :mod:`ipaddress` network membership. A bare IP entry becomes a ``/32`` (IPv4)
  or ``/128`` (IPv6) network.

**No DNS, ever.** Unlike enshroud's original ``_host_in_scope`` — which resolved
hostnames with ``socket.getaddrinfo`` to test CIDR membership — this engine does
zero network I/O. That is deliberate and safety-critical: a scope check runs
*before* any socket is opened, so a DNS lookup here would (a) be egress before
the check even completes and (b) be TOCTOU-unsafe against DNS rebinding, because
the address resolved for the check need not be the address the client later
connects to. A hostname target is therefore matched only against hostname
entries; to authorize a host by address, list its address (or CIDR) explicitly.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

__all__ = ["OutOfScopeError", "Scope", "load_scope"]

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class OutOfScopeError(Exception):
    """Raised when a target is not covered by the authorized scope."""


def _extract_host(target: str) -> str | None:
    """Return the lower-cased host of ``target``, or ``None``.

    Accepts a bare hostname, an IPv4/IPv6 literal, a ``host:port`` pair, or a
    full URL (``https://host:port/path?query``). Performs no network I/O.
    """
    if not target:
        return None
    raw = target.strip()
    if not raw:
        return None

    # A bare IP literal (v4 or v6): normalize via ipaddress and return it.
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        pass

    # Give urlsplit an authority to parse when the input is a bare host (or
    # host:port, or host/path) that carries no "scheme://" prefix.
    candidate = raw if "://" in raw else "//" + raw
    try:
        host = urlsplit(candidate).hostname
    except ValueError:
        return None
    if not host:
        return None
    return host.lower().rstrip(".")


def _parse_network(token: str) -> _Network | None:
    """Return an ``ip_network`` for ``token`` if it is an IP or CIDR, else None.

    ``strict=False`` accepts both a bare address (``198.51.100.7`` -> ``/32``)
    and CIDR notation with host bits set (``192.0.2.5/24`` -> ``192.0.2.0/24``).
    """
    try:
        return ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None


class Scope:
    """A set of authorized hosts and networks loaded from a scope file.

    Build one with :func:`load_scope` (from a file path) or
    :meth:`Scope.from_entries` (from an iterable of entry strings).
    """

    def __init__(
        self,
        hosts: Iterable[str] = (),
        networks: Iterable[_Network] = (),
    ) -> None:
        self.hosts: frozenset[str] = frozenset(
            h.lower().rstrip(".") for h in hosts if h
        )
        self.networks: tuple[_Network, ...] = tuple(networks)

    @classmethod
    def from_entries(cls, entries: Iterable[str]) -> Scope:
        """Build a :class:`Scope` from raw scope-file entries.

        ``#`` comments (whole-line and inline) and blank lines are ignored;
        unparseable entries are kept as inert literal host strings (they never
        match a real target), so a typo can't crash loading.
        """
        hosts: set[str] = set()
        networks: list[_Network] = []
        for entry in entries:
            token = entry.split("#", 1)[0].strip()
            if not token:
                continue
            net = _parse_network(token)
            if net is not None:
                networks.append(net)
            else:
                hosts.add(token.lower().rstrip("."))
        return cls(hosts=hosts, networks=networks)

    def contains(self, target: str) -> bool:
        """Return ``True`` if ``target`` is covered by the scope.

        ``target`` may be a hostname, a subdomain, an IPv4/IPv6 literal, or a
        full URL (the host is extracted). No DNS resolution is performed.
        """
        host = _extract_host(target)
        if host is None:
            return False

        # IP-literal target -> network membership only (never a hostname entry).
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is not None:
            return any(addr in net for net in self.networks)

        # Hostname target -> exact or subdomain match against host entries.
        return any(
            host == entry or host.endswith("." + entry) for entry in self.hosts
        )

    def assert_in_scope(self, target: str) -> None:
        """Raise :class:`OutOfScopeError` if ``target`` is not in scope."""
        if not self.contains(target):
            host = _extract_host(target) or target
            raise OutOfScopeError(
                f"target {host!r} is out of scope; not covered by the scope file"
            )

    def __contains__(self, target: object) -> bool:
        return isinstance(target, str) and self.contains(target)

    def __len__(self) -> int:
        return len(self.hosts) + len(self.networks)

    def __repr__(self) -> str:
        return (
            f"Scope(hosts={len(self.hosts)}, networks={len(self.networks)})"
        )


def load_scope(path: str | Path) -> Scope:
    """Load a scope file and return a :class:`Scope`.

    One host or CIDR per line; ``#`` comments (whole-line and inline) and blank
    lines are ignored. A scope with no valid entries denies every target
    (fail-closed). Raises ``FileNotFoundError`` if ``path`` does not exist.
    """
    p = Path(path)
    with p.open("r", encoding="utf-8") as fh:
        return Scope.from_entries(fh.readlines())
