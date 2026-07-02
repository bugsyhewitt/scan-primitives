"""Scope engine tests: hostname / subdomain / IPv4 / IPv6 / CIDR / URL / files."""
from __future__ import annotations

import pytest

from scan_primitives import OutOfScopeError, Scope, load_scope

# A single scope covering every matching dimension, plus comments / blanks /
# whitespace / an inline-comment + trailing-dot entry (exercises parsing).
SCOPE_ENTRIES = [
    "# authorized targets",
    "",
    "   ",
    "example.com",                          # host + all subdomains
    "api.internal.test",                    # a single specific subdomain
    "203.0.113.0/24",                       # IPv4 CIDR
    "198.51.100.7",                         # single IPv4 -> /32
    "2001:db8::/32",                        # IPv6 CIDR
    "::1",                                  # single IPv6 -> /128
    "trailing.example.   # inline comment",  # inline comment + trailing dot
]


@pytest.fixture()
def scope() -> Scope:
    return Scope.from_entries(SCOPE_ENTRIES)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        # --- exact host (case-insensitive, trailing dot) ---
        ("example.com", True),
        ("EXAMPLE.COM", True),
        ("example.com.", True),
        # --- in-scope subdomain ---
        ("www.example.com", True),
        ("a.b.example.com", True),
        # --- out-of-scope sibling / unrelated ---
        ("notexample.com", False),
        ("example.com.evil.net", False),
        ("example.org", False),
        # --- listing a subdomain does NOT authorize the parent ---
        ("internal.test", False),
        ("api.internal.test", True),
        ("v2.api.internal.test", True),
        # --- full-URL input (host is extracted), with port + path + query ---
        ("https://www.example.com/path?q=1", True),
        ("http://example.com:8443/x", True),
        ("https://evil.net/example.com", False),  # host is evil.net, not example.com
        # --- IPv4 membership / non-membership ---
        ("203.0.113.10", True),
        ("203.0.113.255", True),
        ("203.0.114.1", False),
        ("198.51.100.7", True),
        ("198.51.100.8", False),
        ("http://203.0.113.5:80/", True),  # IPv4 inside a URL
        # --- IPv6 membership / non-membership ---
        ("2001:db8::dead:beef", True),
        ("2001:db9::1", False),
        ("::1", True),
        ("::2", False),
        ("http://[2001:db8::1]:8080/", True),  # bracketed IPv6 in a URL
        # --- inline-comment + trailing-dot entry parsed correctly ---
        ("trailing.example", True),
        ("sub.trailing.example", True),
        # --- a hostname never matches a CIDR entry (no DNS resolution) ---
        ("host.example-that-resolves-into-203-0-113.test", False),
        # --- empty / junk input ---
        ("", False),
    ],
)
def test_contains(scope: Scope, target: str, expected: bool) -> None:
    assert scope.contains(target) is expected
    assert (target in scope) is expected  # __contains__ parity


def test_assert_in_scope_passes_silently(scope: Scope) -> None:
    scope.assert_in_scope("https://www.example.com/")  # must not raise
    scope.assert_in_scope("203.0.113.42")


def test_assert_in_scope_raises_out_of_scope(scope: Scope) -> None:
    with pytest.raises(OutOfScopeError):
        scope.assert_in_scope("https://evil.net/")
    with pytest.raises(OutOfScopeError):
        scope.assert_in_scope("8.8.8.8")


def test_len_counts_hosts_and_networks(scope: Scope) -> None:
    # example.com, api.internal.test, trailing.example  -> 3 hosts
    # 203.0.113.0/24, 198.51.100.7, 2001:db8::/32, ::1   -> 4 networks
    assert len(scope) == 7


def test_load_scope_from_file(tmp_path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "\n".join(
            [
                "# corp engagement",
                "",
                "example.com",
                "10.0.0.0/8   # internal corp network",
                "   ",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sc = load_scope(scope_file)
    assert sc.contains("api.example.com")
    assert sc.contains("10.1.2.3")
    assert not sc.contains("8.8.8.8")
    assert not sc.contains("example.org")


def test_malformed_lines_are_harmless(tmp_path) -> None:
    """Unparseable entries are skipped as inert literals; loading never crashes."""
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "\n".join(
            [
                "example.com",
                "300.1.2.3",        # invalid IPv4 octet -> not a network
                "not a real entry",  # junk
                "http://",           # no host
                "# trailing comment",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sc = load_scope(scope_file)  # must not raise
    assert sc.contains("example.com")
    assert sc.contains("sub.example.com")
    # The junk lines authorize nothing real:
    assert not sc.contains("8.8.8.8")
    assert not sc.contains("evil.com")


def test_empty_scope_denies_all(tmp_path) -> None:
    """A scope with no valid entries is fail-closed: it denies every target."""
    scope_file = tmp_path / "empty.txt"
    scope_file.write_text("# only comments\n\n   \n", encoding="utf-8")
    sc = load_scope(scope_file)
    assert len(sc) == 0
    assert not sc.contains("example.com")
    with pytest.raises(OutOfScopeError):
        sc.assert_in_scope("example.com")


def test_missing_scope_file_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_scope(tmp_path / "does-not-exist.txt")
