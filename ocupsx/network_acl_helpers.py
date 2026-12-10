from __future__ import annotations

import ipaddress
from typing import Dict, List, Optional, Tuple

from .path_helpers_root_aware import Node, parse_int

_SCOPE_RANK: Dict[str, int] = {"none": 0, "unix": 0, "loopback": 1, "local": 2, "private": 2, "host": 2,
                               "hostname": 2, "public": 3, "broad": 4, "any": 5, "all": 5}


def scope_rank(s: str) -> int:
    return _SCOPE_RANK.get(s, 2)


_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "fc00::/7", "fe80::/10")]


def host_scope(h: str) -> str:
    h = (h or "").strip().lower().strip("[]")
    if h in ("*", "", "0.0.0.0", "::", "any", "0"):
        return "any"
    if h in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h.split("%")[0])
    except ValueError:
        return "hostname"
    if ip.is_unspecified:
        return "any"
    if ip.is_loopback:
        return "loopback"
    if any(ip in n for n in _PRIVATE_NETS if n.version == ip.version):
        return "private"
    return "public"


def split_hostport(v: str) -> Tuple[str, Optional[int]]:
    v = v.strip()
    if v.startswith("["):
        end = v.find("]")
        host = v[1:end] if end > 0 else v[1:]
        rest = v[end + 1:] if end > 0 else ""
        port = parse_int(rest[1:]) if rest.startswith(":") else None
        return host, port
    if v.count(":") == 1:
        h, p = v.rsplit(":", 1)
        return h, parse_int(p)
    if v.count(":") > 1:
        return v, None
    if v.isdigit():
        return "*", int(v)
    return v, None


def listen_scope(v: str) -> str:
    v = (v or "").strip()
    if not v:
        return "none"
    if v.startswith("/") or v.startswith("@"):
        return "unix"
    host, _port = split_hostport(v)
    return host_scope(host)


def allow_scope(v: str) -> str:
    """Classify a CUPS Allow / Deny / BrowseAllow value."""
    s = (v or "").strip()
    if s.lower().startswith("from "):
        s = s[5:].strip()
    s = s.lower()
    if s in ("all", "*", "any"):
        return "all"
    if s in ("none", ""):
        return "none"
    if s == "@local" or s.startswith("@if("):
        return "local"
    if s in ("localhost", "127.0.0.1", "::1", "[::1]"):
        return "loopback"
    if s.startswith("*.") or s.startswith("."):
        return "broad"
    if "*" in s:
        base = s.replace(".*", "").rstrip(".")
        parts = [p for p in base.split(".") if p]
        if parts and all(p.isdigit() for p in parts):
            if len(parts) <= 1:
                return "broad"
            guess = ".".join(parts + ["0"] * (4 - len(parts)))
            return "local" if host_scope(guess) == "private" else "public"
        return "broad"
    if "/" in s:
        try:
            net = ipaddress.ip_network(s.strip("[]"), strict=False)
        except ValueError:
            return "host"
        if net.prefixlen == 0:
            return "all"
        if (net.version == 4 and net.prefixlen <= 8) or (net.version == 6 and net.prefixlen < 32):
            return "broad"
        if net.is_loopback:
            return "loopback"
        return "local" if any(net.subnet_of(n) for n in _PRIVATE_NETS if n.version == net.version) else "public"
    hs = host_scope(s)
    if hs == "private":
        return "local"
    if hs == "hostname":
        return "host"
    if hs == "any":
        return "all"
    return hs


def _acl_values(n: Node) -> List[str]:
    a = n.args.strip()
    if a.lower().startswith("from "):
        a = a[5:]
    return a.split() or [""]


def access_of(block: Node) -> Tuple[str, str]:
    """Effective client scope admitted by a Location / Limit block.
    Returns (scope, short evidence)."""
    order = block.get("Order", "").lower().replace(" ", "")
    allows = [(v, allow_scope(v)) for n in block.directives("Allow") for v in _acl_values(n)]
    denies = [(v, allow_scope(v)) for n in block.directives("Deny") for v in _acl_values(n)]
    deny_all = any(s == "all" for _v, s in denies)
    best = max(allows, key=lambda x: scope_rank(x[1]), default=("", "loopback"))
    if order == "deny,allow":
        if not deny_all:
            return "all", "Order deny,allow" + (" (no Deny)" if not denies else " (Deny not all)")
        return best[1], ("Allow " + best[0]) if best[0] else "Deny all"
    if not allows and not denies and not order:
        return "default", "no Order/Allow"
    if not allows:
        return "loopback", "Order " + (order or "allow,deny") + ", no Allow"
    return best[1], "Allow " + best[0]


def location_path(n: Node) -> str:
    p = n.args.strip().strip("\"'") or "/"
    return p.rstrip("/") or "/"
