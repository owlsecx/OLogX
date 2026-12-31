from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .finding_model import finding
from .ingest import iter_lines
from .ip_helpers import _IPV4_RE, norm_ip, valid_ip
from .ui_primitives import warn

# ═══════════════════════════════════════════════════════════════
# IOC MATCHING
# ═══════════════════════════════════════════════════════════════


_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)

class IOCSet:
    def __init__(self) -> None:
        self.ips: Set[str] = set()
        self.nets: List[Any] = []
        self.domains: Set[str] = set()
        self.hashes: Set[str] = set()
        self.notes: Dict[str, str] = {}
        self.sources: List[str] = []

    def __len__(self) -> int:
        return len(self.ips) + len(self.nets) + len(self.domains) + len(self.hashes)

    def summary(self) -> str:
        return (f"{len(self.ips)} IPs, {len(self.nets)} CIDRs, {len(self.domains)} domains, "
                f"{len(self.hashes)} hashes")

    def add(self, token: str, note: str = "") -> bool:
        t = token.strip().strip(",;\"'").lower()
        if not t:
            return False
        t = t.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")
        if t.startswith(("http://", "https://")):
            t = re.sub(r"^https?://", "", t).split("/")[0].split(":")[0]
        if "/" in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
                self.nets.append(net)
                self.notes[str(net)] = note
                return True
            except ValueError:
                pass
        if valid_ip(t):
            t = norm_ip(t)
            self.ips.add(t)
        elif _HASH_RE.fullmatch(t):
            self.hashes.add(t)
        elif _DOMAIN_RE.fullmatch(t):
            self.domains.add(t.rstrip("."))
        else:
            return False
        if note:
            self.notes[t] = note
        return True

def load_iocs(paths: List[str]) -> IOCSet:
    """Raises ValueError if a list cannot be read or holds nothing usable."""
    iocs = IOCSet()
    for p in paths:
        path, before = Path(p).expanduser(), len(iocs)
        useless = 0
        try:
            for _, line in iter_lines(path):
                s, _, note = line.strip().partition("#")
                if not s.strip() or s.startswith(("//", ";")):
                    continue
                if not any(iocs.add(f, note.strip()) for f in re.split(r"[,\t ]+", s.strip()) if f):
                    useless += 1
        except (OSError, EOFError, ValueError) as e:
            raise ValueError(f"cannot read {path}: {getattr(e, 'strerror', None) or e}") from e
        if len(iocs) == before:
            raise ValueError(f"no address, domain or hash in {path}")
        if useless:
            warn(f"{path}: {useless} line(s) without a usable indicator")
        iocs.sources.append(str(path))
    return iocs

def _domain_hit(text: str, domains: Set[str]) -> Optional[str]:
    for m in _DOMAIN_RE.finditer(text.lower()):
        d = m.group(0)
        parts = d.split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if cand in domains:
                return cand
    return None

_IPV6_WORD = re.compile(r"(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])", re.I)

def _addresses(ip: str, text: str) -> List[str]:
    """The address an event is about, then every other one in its text."""
    out = [ip] if ip else []
    for word in _IPV4_RE.findall(text) + [w for w in _IPV6_WORD.findall(text) if valid_ip(w)]:
        if norm_ip(word) not in out:
            out.append(norm_ip(word))
    return out

def match_iocs(events: List[Dict[str, Any]], iocs: IOCSet) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not len(iocs):
        return out
    hits: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def rec(kind: str, val: str, ev: Dict[str, Any]) -> None:
        k = (kind, val)
        h = hits.get(k)
        if h is None:
            hits[k] = {"count": 1, "first": ev.get("ts"), "last": ev.get("ts"), "ev": ev}
        else:
            h["count"] += 1
            if ev.get("ts"):
                h["last"] = ev["ts"]

    for ev in events:
        blob = " ".join(str(ev.get(k, "")) for k in ("msg", "uri", "referer", "ua", "cmd", "host"))
        if iocs.domains:
            d = _domain_hit(blob, iocs.domains)
            if d:
                rec("domain", d, ev)
        if iocs.hashes:
            for hm in _HASH_RE.finditer(blob):
                if hm.group(0).lower() in iocs.hashes:
                    rec("hash", hm.group(0).lower(), ev)
        for ip in _addresses(ev.get("ip") or "", blob):
            if ip in iocs.ips:
                rec("ip", ip, ev)
                continue
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            net = next((n for n in iocs.nets if a.version == n.version and a in n), None)
            if net:
                rec("cidr", f"{ip} ∈ {net}", ev)
    for (kind, val), h in hits.items():
        ev = h["ev"]
        note = iocs.notes.get(val.rsplit(" ", 1)[-1], "")
        sev = "critical" if ev.get("action") in ("ssh_accepted", "sudo_cmd") or \
            (ev.get("kind") == "http" and 200 <= (ev.get("status") or 0) < 300) else "high"
        out.append(finding(
            "ioc_match", sev, f"IOC {kind} {val} seen {h['count']}× ({ev.get('service') or ev.get('kind')})",
            (f"Note: {note}. " if note else "") + f"First in {ev.get('source')}:{ev.get('line')}",
            ip=ev.get("ip", ""), user=ev.get("user", ""), host=ev.get("host", ""), count=h["count"],
            first=h["first"], last=h["last"], evidence=ev.get("raw", ev.get("msg", "")),
            fix="Treat as confirmed malicious contact; scope all hosts for the same indicator."))
    return out
