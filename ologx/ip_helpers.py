from __future__ import annotations

import ipaddress
import re
from typing import Dict

# ═══════════════════════════════════════════════════════════════
# IP HELPERS / OFFLINE GEO CLASSIFIER
# ═══════════════════════════════════════════════════════════════


_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

_BOGON_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24",
    "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "100::/64", "2001:db8::/32", "fe80::/10", "ff00::/8")]

_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]

_GEO_CACHE: Dict[str, str] = {}

def geo_class(ip: str) -> str:
    """Offline-only classification: private / loopback / bogon / public / invalid."""
    if not ip:
        return "none"
    c = _GEO_CACHE.get(ip)
    if c:
        return c
    try:
        a = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        res = "invalid"
    else:
        if a.is_loopback:
            res = "loopback"
        elif any(a in n for n in _PRIVATE_NETS):
            res = "private"
        elif any(a in n for n in _BOGON_NETS if n.version == a.version):
            res = "bogon"
        else:
            res = "public"
    if len(_GEO_CACHE) < 200000:
        _GEO_CACHE[ip] = res
    return res

def norm_ip(text: str) -> str:
    """One spelling for every address; an IPv4 address inside an IPv6 one is that address."""
    try:
        a = ipaddress.ip_address(text.strip("[]").split("%")[0])
    except ValueError:
        return text
    mapped = getattr(a, "ipv4_mapped", None)
    return str(mapped or a)

def valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False
