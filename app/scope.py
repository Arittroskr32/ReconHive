"""Scope engine.

Every scope line becomes a Rule. A target is IN scope only when it matches an
in-scope rule and no out-of-scope rule (deny by default, out always wins).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit

WILDCARD = "wildcard"
DOMAIN = "domain"
URL_PREFIX = "url_prefix"
IP = "ip"
CIDR = "cidr"

_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class ScopeError(ValueError):
    pass


def split_lines(text_or_list: str | Iterable[str]) -> list[str]:
    """Accept a textarea string (newline or comma separated) or a list."""
    if isinstance(text_or_list, str):
        parts = re.split(r"[\n,]", text_or_list)
    else:
        parts = []
        for item in text_or_list:
            parts.extend(re.split(r"[\n,]", item))
    out = []
    for p in parts:
        p = p.strip()
        if p and not p.startswith("#"):
            out.append(p)
    return out


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@dataclass
class Target:
    """A normalised asset: host plus optional path."""
    host: str
    path: str = ""          # "" means a bare host (no URL given)
    scheme: str = ""
    port: int | None = None
    raw: str = ""


def parse_target(value: str) -> Target | None:
    """Parse anything a tool might print: host, host:port, URL."""
    raw = value
    value = _ANSI_RE.sub("", value).strip()
    if not value:
        return None
    # naabu style "host:port" or httpx json may be passed as URL
    if "://" not in value:
        if "/" in value or "?" in value:
            value = "http://" + value
            scheme = ""
        else:
            # bare host or host:port
            host, port = value, None
            if value.count(":") == 1:
                h, p = value.rsplit(":", 1)
                if p.isdigit():
                    host, port = h, int(p)
            host = normalize_host(host)
            if not host:
                return None
            return Target(host=host, port=port, raw=raw)
    else:
        scheme = None
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return None
    if scheme is None:
        scheme = (parts.scheme or "").lower()
    host = normalize_host(host)
    if not host:
        return None
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    path = parts.path or "/"
    return Target(host=host, path=path, scheme=scheme, port=port, raw=raw)


@dataclass
class Rule:
    raw: str
    kind: str
    host: str = ""
    path: str = ""
    network: object = None
    port: int | None = None   # only for URL rules with an explicit non-default port

    def to_dict(self) -> dict:
        d = {"raw": self.raw, "kind": self.kind, "host": self.host}
        if self.path:
            d["path"] = self.path
        if self.port:
            d["port"] = self.port
        return d

    def matches(self, t: Target, root_as_wildcard: bool = False) -> bool:
        if self.kind in (IP, CIDR):
            if not is_ip(t.host):
                return False
            return ipaddress.ip_address(t.host) in self.network
        if self.kind == WILDCARD:
            return t.host.endswith("." + self.host)
        if self.kind == DOMAIN:
            if t.host == self.host:
                return True
            return root_as_wildcard and t.host.endswith("." + self.host)
        if self.kind == URL_PREFIX:
            if t.host != self.host:
                return False
            if self.port and t.port != self.port:
                return False
            if not self.path or self.path == "/":
                return True
            if not t.path:
                # bare host vs a path-limited rule: the host itself is not
                # fully in scope, only that path
                return False
            p = self.path.rstrip("/")
            return t.path == p or t.path.startswith(p + "/") or t.path.startswith(p + "?")
        return False


def parse_rule(line: str) -> Rule:
    raw = line.strip()
    s = raw.lower()
    if not s:
        raise ScopeError("empty line")
    # IP / CIDR
    try:
        if "/" in s and "://" not in s:
            net = ipaddress.ip_network(s, strict=False)
            return Rule(raw=raw, kind=CIDR, host=str(net), network=net)
        ipaddress.ip_address(s)
        return Rule(raw=raw, kind=IP, host=s, network=ipaddress.ip_network(s))
    except ValueError:
        pass
    if "://" in s:
        try:
            parts = urlsplit(s)
            host = parts.hostname or ""
            port = parts.port
        except ValueError as e:
            raise ScopeError(f"bad URL: {e}")
        if (parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443):
            port = None
        if not host:
            raise ScopeError("URL has no host")
        if "*" in host:
            if host.startswith("*.") and "*" not in host[2:]:
                # https://*.example.com -> wildcard
                return _wildcard(raw, host)
            raise ScopeError("wildcards inside URLs are only supported as https://*.domain")
        host = normalize_host(host)
        if not _HOST_RE.match(host) and not is_ip(host):
            raise ScopeError(f"invalid host '{host}'")
        path = parts.path.rstrip("/")
        return Rule(raw=raw, kind=URL_PREFIX, host=host, path=path, port=port)
    s = s.rstrip("/")
    if "/" in s:
        # example.com/path without scheme
        return parse_rule("https://" + s)
    if "*" in s:
        return _wildcard(raw, s)
    host = normalize_host(s)
    if ":" in host:
        host = host.split(":", 1)[0]
    if not _HOST_RE.match(host):
        raise ScopeError(f"invalid domain '{host}'")
    return Rule(raw=raw, kind=DOMAIN, host=host)


def _wildcard(raw: str, s: str) -> Rule:
    if not s.startswith("*."):
        raise ScopeError("wildcard must look like *.example.com")
    rest = normalize_host(s[2:])
    if "*" in rest:
        raise ScopeError("only one leading wildcard is supported (e.g. *.example.com); *.example.* is not")
    if not _HOST_RE.match(rest) or "." not in rest:
        raise ScopeError(f"invalid wildcard domain '{rest}'")
    return Rule(raw=raw, kind=WILDCARD, host=rest)


@dataclass
class Scope:
    in_rules: list[Rule] = field(default_factory=list)
    out_rules: list[Rule] = field(default_factory=list)
    root_as_wildcard: bool = False
    errors: list[dict] = field(default_factory=list)

    @classmethod
    def from_lists(cls, in_lines, out_lines=(), root_as_wildcard=False) -> "Scope":
        sc = cls(root_as_wildcard=root_as_wildcard)
        for side, lines, bucket in (("in", in_lines, sc.in_rules), ("out", out_lines, sc.out_rules)):
            for line in split_lines(lines or []):
                try:
                    bucket.append(parse_rule(line))
                except ScopeError as e:
                    sc.errors.append({"side": side, "line": line, "error": str(e)})
        return sc

    @classmethod
    def from_project(cls, project: dict) -> "Scope":
        s = project.get("scope", {})
        return cls.from_lists(s.get("in", []), s.get("out", []), bool(s.get("treat_root_as_wildcard")))

    def check(self, value: str) -> dict:
        t = parse_target(value)
        if t is None:
            return {"target": value, "in_scope": False, "reason": "could not parse target", "rule": None}
        for r in self.out_rules:
            # out-of-scope DOMAIN rules never expand to subdomains
            if r.matches(t, root_as_wildcard=False):
                return {"target": value, "in_scope": False, "reason": "matches out-of-scope rule", "rule": r.raw}
        for r in self.in_rules:
            if r.matches(t, root_as_wildcard=self.root_as_wildcard):
                return {"target": value, "in_scope": True, "reason": "matches in-scope rule", "rule": r.raw}
        return {"target": value, "in_scope": False, "reason": "no in-scope rule matches (deny by default)", "rule": None}

    def is_in(self, value: str) -> bool:
        return self.check(value)["in_scope"]

    def filter(self, lines: Iterable[str], key=None) -> tuple[list[str], list[str]]:
        """Split lines into (kept, dropped). key extracts the target from a line."""
        kept, dropped = [], []
        for line in lines:
            if not line.strip():
                continue
            target = key(line) if key else line
            (kept if target and self.is_in(target) else dropped).append(line)
        return kept, dropped

    # --- seeds for tools -------------------------------------------------
    def subfinder_roots(self) -> list[str]:
        roots = [r.host for r in self.in_rules if r.kind == WILDCARD]
        if self.root_as_wildcard:
            roots += [r.host for r in self.in_rules if r.kind == DOMAIN]
        return _uniq(roots)

    def direct_hosts(self) -> list[str]:
        return _uniq([r.host for r in self.in_rules if r.kind == DOMAIN])

    def direct_urls(self) -> list[str]:
        urls = []
        for r in self.in_rules:
            if r.kind == URL_PREFIX:
                # keep scheme from the raw rule if given
                scheme = r.raw.split("://", 1)[0].lower() if "://" in r.raw else "https"
                host = f"[{r.host}]" if ":" in r.host else r.host
                port = f":{r.port}" if r.port else ""
                urls.append(f"{scheme}://{host}{port}{r.path or ''}")
        return _uniq(urls)

    def url_hosts(self) -> list[str]:
        return _uniq([r.host for r in self.in_rules if r.kind == URL_PREFIX])

    def ip_targets(self) -> list[str]:
        return _uniq([r.host for r in self.in_rules if r.kind in (IP, CIDR)])

    def summary(self) -> dict:
        return {
            "in": [r.to_dict() for r in self.in_rules],
            "out": [r.to_dict() for r in self.out_rules],
            "errors": self.errors,
            "root_as_wildcard": self.root_as_wildcard,
        }


def _uniq(items):
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out
