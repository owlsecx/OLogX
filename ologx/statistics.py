from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .colour_design_system import C, color
from .config import CONFIG
from .detect_auth import _repeat, login_attempts
from .finding_model import iso
from .ip_helpers import geo_class

# ═══════════════════════════════════════════════════════════════
# STATISTICS
# ═══════════════════════════════════════════════════════════════


def compute_stats(events: List[Dict[str, Any]], top: Optional[int] = None) -> Dict[str, Any]:
    n = int(top or CONFIG.get("top_n", 10))
    ips: Counter = Counter()
    fail_ips: Counter = Counter()
    uris: Counter = Counter()
    statuses: Counter = Counter()
    users: Counter = Counter()
    services: Counter = Counter()
    hosts: Counter = Counter()
    actions: Counter = Counter()
    methods: Counter = Counter()
    uas: Counter = Counter()
    geo: Counter = Counter()
    hourly: Counter = Counter()
    daily: Counter = Counter()
    bytes_by_ip: Counter = Counter()
    attempts = {id(ev) for ev in login_attempts(events)}
    first: Optional[datetime] = None
    last: Optional[datetime] = None
    for ev in events:
        ip = ev.get("ip") or ""
        if ip:
            ips[ip] += 1
            geo[geo_class(ip)] += 1
            if id(ev) in attempts:
                fail_ips[ip] += _repeat(ev)
        if ev.get("kind") == "http":
            if ev.get("uri"):
                uris[ev["uri"].split("?")[0][:120]] += 1
            statuses[ev.get("status") or 0] += 1
            if ev.get("method"):
                methods[ev["method"]] += 1
            if ev.get("ua"):
                uas[ev["ua"][:90]] += 1
            if ip:
                bytes_by_ip[ip] += ev.get("size") or 0
        if ev.get("user"):
            users[ev["user"]] += 1
        services[ev.get("service") or ev.get("kind") or "?"] += 1
        if ev.get("host"):
            hosts[ev["host"]] += 1
        actions[ev.get("action") or "?"] += 1
        ts = ev.get("ts")
        if ts:
            hourly[ts.hour] += 1
            daily[ts.strftime("%Y-%m-%d")] += 1
            if first is None or ts < first:
                first = ts
            if last is None or ts > last:
                last = ts
    st_class: Counter = Counter()
    for s, c in statuses.items():
        st_class[f"{s // 100}xx" if s else "n/a"] += c
    return {
        "events": len(events), "first": iso(first), "last": iso(last),
        "unique_ips": len(ips), "unique_users": len(users),
        "top_ips": ips.most_common(n), "top_fail_ips": fail_ips.most_common(n),
        "top_uris": uris.most_common(n), "top_users": users.most_common(n),
        "top_ua": uas.most_common(n), "top_bytes": bytes_by_ip.most_common(n),
        "status": sorted(statuses.items()), "status_class": dict(st_class),
        "methods": dict(methods), "services": services.most_common(n),
        "hosts": hosts.most_common(n), "actions": actions.most_common(25),
        "geo": dict(geo), "hourly": {h: hourly.get(h, 0) for h in range(24)},
        "daily": dict(sorted(daily.items())),
    }

def ascii_histogram(hourly: Dict[Any, int], width: int = 40) -> List[str]:
    """Render a 24-row hourly histogram (keys may be int or str after JSON)."""
    vals = {int(k): int(v) for k, v in hourly.items()}
    peak = max(vals.values()) if vals else 0
    whs = int(CONFIG.get("work_hours_start", 7))
    whe = int(CONFIG.get("work_hours_end", 20))
    rows = []
    for h in range(24):
        v = vals.get(h, 0)
        bar_len = int(round(width * v / peak)) if peak else 0
        clr = C.CYAN if whs <= h < whe else C.MAGENTA
        bar = color("█" * bar_len, clr) + color("·" * (width - bar_len), C.DIM)
        rows.append(f"  {h:02d}:00 │{bar}│ {v:>7,}")
    return rows

def ascii_bars(pairs: List[Tuple[Any, int]], width: int = 30, label_w: int = 28) -> List[str]:
    if not pairs:
        return ["  │ (none)"]
    peak = max(c for _, c in pairs) or 1
    out = []
    for k, c in pairs:
        lab = str(k)
        lab = lab if len(lab) <= label_w else lab[:label_w - 1] + "…"
        n = max(1, int(width * c / peak)) if c else 0
        out.append(f"  │ {lab:<{label_w}} {color('■' * n, C.CYAN)} {c:,}")
    return out
