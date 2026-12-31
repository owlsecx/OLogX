from __future__ import annotations

import ipaddress
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .finding_model import iso
from .ingest import IngestStats, iter_lines, sniff_format
from .parsers_structured import parse_line
from .ui_primitives import progress_bar

# ═══════════════════════════════════════════════════════════════
# FILTERS + LOADING PIPELINE
# ═══════════════════════════════════════════════════════════════


class Filters:
    """Event filter applied while streaming (cheap checks first).
    Raises ValueError for a filter that cannot work."""
    def __init__(self, since: Optional[datetime] = None, until: Optional[datetime] = None,
                 host: str = "", user: str = "", ip: str = "", service: str = "",
                 kinds: Optional[Set[str]] = None, grep: str = "") -> None:
        self.since, self.until = since, until
        self.host, self.user, self.ip = host.lower(), user.lower(), ip.strip()
        self.service = service.lower()
        self.kinds = kinds
        self.grep: Optional[re.Pattern] = None
        if grep:
            try:
                self.grep = re.compile(grep, re.I)
            except re.error as e:
                raise ValueError(f"not a valid pattern: {grep} ({e})") from e
        self._net = None
        if self.ip:
            try:
                self._net = ipaddress.ip_network(self.ip, strict=False)
            except ValueError as e:
                raise ValueError(f"no address or network: {self.ip}") from e

    def active(self) -> bool:
        return any([self.since, self.until, self.host, self.user, self.ip, self.service,
                    self.kinds, self.grep])

    def describe(self) -> str:
        parts = []
        if self.since:
            parts.append(f"since={iso(self.since)}")
        if self.until:
            parts.append(f"until={iso(self.until)}")
        for k in ("host", "user", "ip", "service"):
            if getattr(self, k):
                parts.append(f"{k}={getattr(self, k)}")
        if self.kinds:
            parts.append("kinds=" + ",".join(sorted(self.kinds)))
        if self.grep:
            parts.append(f"grep={self.grep.pattern}")
        return " ".join(parts) or "none"

    def match(self, ev: Dict[str, Any]) -> bool:
        if self.kinds and ev.get("kind") not in self.kinds:
            return False
        ts = ev.get("ts")
        if self.since and (ts is None or ts < self.since) or self.until and (ts is None or ts > self.until):
            return False
        if self.host and self.host not in str(ev.get("host", "")).lower():
            return False
        if self.user and self.user != str(ev.get("user", "")).lower() \
                and self.user != str(ev.get("target", "")).lower():
            return False
        if self.service and self.service not in str(ev.get("service", "")).lower():
            return False
        if self.ip:
            try:
                if ipaddress.ip_address(str(ev.get("ip", ""))) not in self._net:
                    return False
            except ValueError:
                return False
        if self.grep and not self.grep.search(str(ev.get("msg", "")) + " " + str(ev.get("uri", ""))):
            return False
        return True

SSH_KINDS = {"auth", "priv", "account", "cron"}
WEB_KINDS = {"http", "http_error"}

def load_events(paths: List[Path], flt: Optional[Filters] = None, fmt: str = "auto",
                live: bool = False) -> Tuple[List[Dict[str, Any]], IngestStats]:
    """Stream every file line by line, parse, filter and collect events."""
    stats = IngestStats()
    events: List[Dict[str, Any]] = []
    cap = int(CONFIG.get("max_events", 2000000))
    total = len(paths)
    for idx, path in enumerate(paths, 1):
        try:
            if not path.is_file():
                stats.errors.append(f"{path}: not a readable file")
                continue
        except OSError as e:
            stats.errors.append(f"{path}: {e}")
            continue
        ffmt = sniff_format(path) if fmt == "auto" else fmt
        if ffmt == "empty":                              # or unreadable: reading it says why
            ffmt = "generic"
        stats.files.append(str(path))
        stats.by_format[ffmt] += 1
        if live:
            sys.stderr.write("\r" + progress_bar(idx - 1, total, label=path.name[:40]) + "   ")
            sys.stderr.flush()
        src = path.name
        last_ts: Optional[datetime] = None
        for lineno, line in iter_lines(path, stats):
            stats.lines += 1
            if not line.strip():
                continue
            ev = parse_line(line, ffmt)
            if ev is None:
                stats.unparsed += 1
                continue
            stats.parsed += 1
            stats.loose += ev.get("kind") == "generic"
            stats.year_assumed += bool(ev.pop("year_assumed", False))
            ev["source"], ev["line"] = src, lineno
            ev["file"] = idx
            if ev["ts"] is not None and last_ts is not None and ev["ts"] < last_ts - timedelta(hours=1):
                ev["backwards"] = int((last_ts - ev["ts"]).total_seconds())
            if ev["ts"] is not None:
                last_ts = ev["ts"]
            if flt is not None and not flt.match(ev):
                stats.no_time += ev["ts"] is None and bool(flt.since or flt.until)
                continue
            if len(events) >= cap:
                stats.truncated = True
                break
            if ev.get("kind") == "http":
                ev.pop("line_raw", None)
            else:
                ev["raw"] = line[:500]
            events.append(ev)
        if stats.truncated:
            break
    if live:
        sys.stderr.write("\r" + progress_bar(total, total, label="done") + " " * 30 + "\n")
        sys.stderr.flush()
    return events, stats

def sort_timeline(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(events, key=lambda e: (e.get("ts") or datetime.min, e.get("source", ""),
                                         e.get("line", 0)))
