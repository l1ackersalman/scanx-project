"""
Scope rules per organization.

Patterns (one per line, # comments allowed):
  example.com       → example.com and every subdomain
  *.example.com     → subdomains only (not example.com itself)
  api.example.com   → that host and its subdomains

If an organization has include rules, a host must match one of them.
Exclude rules always win. No rules at all = everything allowed.
"""
from __future__ import annotations

import re

_PATTERN = re.compile(r"^(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$")


def parse(text: str) -> tuple[list[str], list[str]]:
    """Returns (valid patterns, invalid lines)."""
    good, bad = [], []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        line = line.removeprefix("https://").removeprefix("http://").split("/")[0]
        (good if _PATTERN.match(line) else bad).append(line)
    return good, bad


def host_of(value: str) -> str:
    value = (value or "").strip().lower()
    if "://" in value:
        value = value.split("://", 1)[1]
    return value.split("/")[0].split(":")[0].rstrip(".")


def _matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base)
    return host == pattern or host.endswith("." + pattern)


def check(program, host_or_url: str) -> tuple[bool, str]:
    """(allowed, reason) for a host or URL under the program's scope rules."""
    host = host_of(host_or_url)
    if program is None:
        return True, ""
    include, _ = parse(program.scope_include)
    exclude, _ = parse(program.scope_exclude)
    for pattern in exclude:
        if _matches(host, pattern):
            return False, f"{host} is out of scope (excluded by “{pattern}”)."
    if include and not any(_matches(host, p) for p in include):
        return False, f"{host} is not in {program.name}'s scope."
    return True, ""


def filter_urls(program, urls: list[str]) -> tuple[list[str], int]:
    """Keep only in-scope URLs/hosts; returns (kept, number removed)."""
    kept = [u for u in urls if check(program, u)[0]]
    return kept, len(urls) - len(kept)


def has_rules(program) -> bool:
    return bool(program and (parse(program.scope_include)[0] or parse(program.scope_exclude)[0]))
