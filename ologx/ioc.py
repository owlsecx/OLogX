from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .finding_model import finding
from .ingest import iter_lines
from .ip_helpers import _IPV4_RE, valid_ip
from .ui_primitives import err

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
                self.nets.append(ipaddress.ip_network(t, strict=False))
                self.notes[t] = note
                return True
            except ValueError:
                pass
        if valid_ip(t):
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
    iocs = IOCSet()
    for p in paths:
        path = Path(p).expanduser()
        try:
            for _, line in iter_lines(path):
                s = line.strip()
                if not s or s.startswith(("#", "//", ";")):
                    continue
                note = ""
                if "#" in s:
                    s, note = s.split("#", 1)
                fields = re.split(r"[,\t ]+", s.strip())
                for f in fields[:3]:
                    if iocs.add(f, note.strip()):
                        break
            iocs.sources.append(str(path))
        except OSError as e:
            err(f"Cannot read IOC file {path}: {e}")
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
        ip = ev.get("ip") or ""
        if ip:
            if ip in iocs.ips:
                rec("ip", ip, ev)
            elif iocs.nets:
                try:
                    a = ipaddress.ip_address(ip)
                    for n in iocs.nets:
                        if a.version == n.version and a in n:
                            rec("cidr", f"{ip} ∈ {n}", ev)
                            break
                except ValueError:
                    pass
        blob = " ".join(str(ev.get(k, "")) for k in ("msg", "uri", "referer", "ua", "cmd", "host"))
        if iocs.domains:
            d = _domain_hit(blob, iocs.domains)
            if d:
                rec("domain", d, ev)
        if iocs.hashes:
            for hm in _HASH_RE.finditer(blob):
                if hm.group(0).lower() in iocs.hashes:
                    rec("hash", hm.group(0).lower(), ev)
        if iocs.ips and not ip:
            for im in _IPV4_RE.finditer(blob):
                if im.group(0) in iocs.ips:
                    rec("ip", im.group(0), ev)
                    break
    for (kind, val), h in hits.items():
        ev = h["ev"]
        note = iocs.notes.get(val.split(" ")[0], "")
        sev = "critical" if ev.get("action") in ("ssh_accepted", "sudo_cmd") or \
            (ev.get("kind") == "http" and 200 <= (ev.get("status") or 0) < 300) else "high"
        out.append(finding(
            "ioc_match", sev, f"IOC {kind} {val} seen {h['count']}× ({ev.get('service') or ev.get('kind')})",
            (f"Note: {note}. " if note else "") + f"First in {ev.get('source')}:{ev.get('line')}",
            ip=ev.get("ip", ""), user=ev.get("user", ""), host=ev.get("host", ""), count=h["count"],
            first=h["first"], last=h["last"], evidence=ev.get("raw", ev.get("msg", "")),
            fix="Treat as confirmed malicious contact; scope all hosts for the same indicator."))
    return out
