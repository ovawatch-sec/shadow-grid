"""Optional in-scope ALLOWLIST for target traffic (SHADOWGRID_SCOPE).

ShadowGrid's native scope model is a denylist: everything under the seed domain
is a target unless an out-of-scope pattern excludes it. Bug-bounty programmes
work the other way round: only listed hosts may be touched, and subdomain
enumeration routinely discovers hosts the programme never authorised. When
SHADOWGRID_SCOPE is set, only hosts matching it are handed to (or reachable
from) the active tools; passive OSINT lookups are unaffected.

Pattern semantics:
  ``app.example.com``   that exact host
  ``*.example.com``     example.com itself and every subdomain, any depth
Precedence: an exact allowlist entry beats an out-of-scope wildcard (the common
``app.example.com`` in scope / ``*.example.com`` out of scope pattern); otherwise an
out-of-scope match excludes the host, and a host matching no entry is excluded.
"""
from __future__ import annotations

import fnmatch
import os
import re
from typing import Iterable
from urllib.parse import urlsplit

SCOPE_ENV = "SHADOWGRID_SCOPE"


def scope_allowlist() -> list[str]:
    """The configured allowlist patterns (whitespace/comma separated), or []."""
    raw = os.environ.get(SCOPE_ENV, "")
    return [p.strip().lower().rstrip(".") for p in re.split(r"[\s,]+", raw) if p.strip()]


def host_of(value: str) -> str:
    """Hostname of a URL or bare host[:port], lower-cased; '' when there is none."""
    value = (value or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "//" + value
    try:
        return (urlsplit(value).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host == suffix or host.endswith("." + suffix)
    if "*" in pattern:
        return fnmatch.fnmatch(host, pattern)
    return host == pattern


def host_in_scope(value: str, allowlist: list[str] | None = None,
                  oos: Iterable[str] = ()) -> bool:
    """True when ``value`` (host or URL) may receive target traffic.

    With no allowlist configured every host is allowed (caller applies its own
    denylist); with one, the precedence documented in the module docstring applies.
    """
    allow = scope_allowlist() if allowlist is None else allowlist
    if not allow:
        return True
    host = host_of(value)
    if not host:
        return False
    if any(host == p for p in allow if "*" not in p):
        return True
    if any(_matches(host, str(p).strip().lower()) for p in oos if str(p).strip()):
        return False
    return any(_matches(host, p) for p in allow)


# ── crawler scope (katana -cs / -cos) ─────────────────────────────────────────
# A crawler decides scope per discovered link, so it needs the allowlist as URL
# regexes. RE2 (Go) has no lookahead, so "exact in-scope host beats an
# out-of-scope wildcard" cannot always be expressed; crawl_scope_regexes() then
# returns None and the caller must fall back to crawling only the start host.

def _host_regex(pattern: str) -> str:
    if pattern.startswith("*."):
        return r"(?:[^/?#@]+\.)?" + re.escape(pattern[2:])
    return re.escape(pattern)


def _url_regex(patterns: list[str]) -> str:
    hosts = "|".join(_host_regex(p) for p in patterns)
    return rf"^https?://(?:{hosts})(?::\d+)?(?:[/?#]|$)"


def _overlap(a: str, b: str) -> bool:
    """Could some host match both patterns? (conservative: suffix either way)"""
    a, b = a.removeprefix("*."), b.removeprefix("*.")
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def crawl_scope_regexes(allowlist: list[str], oos: Iterable[str]) -> tuple[str, str | None] | None:
    """(in-scope regex, out-of-scope regex or None) for a crawler, or None when the
    allowlist/OOS combination cannot be expressed without lookahead."""
    allow = [p for p in allowlist if p]
    if not allow or any("*" in p and not p.startswith("*.") for p in allow):
        return None
    exact = [p for p in allow if "*" not in p]
    wild = [p for p in allow if p.startswith("*.")]
    deny: list[str] = []
    for raw in oos:
        pattern = str(raw).strip().lower().rstrip(".")
        if not pattern:
            continue
        if "*" in pattern and not pattern.startswith("*."):
            return None
        if not any(_matches(e, pattern) for e in exact):
            deny.append(pattern)           # no conflict with an exact entry
        elif any(_overlap(w, pattern) for w in wild):
            return None                    # needs "deny P except E": inexpressible
        # else: dropping P is safe — only exact entries (which win) can match under it
    return _url_regex(allow), (_url_regex(deny) if deny else None)
