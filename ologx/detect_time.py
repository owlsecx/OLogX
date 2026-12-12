from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List

from .finding_model import finding

# ═══════════════════════════════════════════════════════════════
# DETECTION ENGINE — TIME ANOMALIES
# ═══════════════════════════════════════════════════════════════


def detect_time(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now = datetime.now()
    future = [e for e in events if e.get("ts") and e["ts"] > now + timedelta(minutes=10)]
    if future:
        out.append(finding(
            "time_anomaly", "medium", f"{len(future)} event(s) timestamped in the future",
            "Clock skew or tampered logs.", count=len(future), first=future[0]["ts"],
            last=future[-1]["ts"], evidence=future[0].get("raw", "")[:200],
            fix="Check NTP (timedatectl) and log integrity."))
    back = [e for e in events if e.get("backwards")]
    if back:
        worst = max(back, key=lambda e: e["backwards"])
        out.append(finding(
            "time_anomaly", "medium" if worst["backwards"] > 86400 else "low",
            f"{len(back)} out-of-order timestamp jump(s) — worst {worst['backwards'] // 60} min backwards",
            f"In {worst.get('source')}:{worst.get('line')}. Could be log splicing, rotation merge or skew.",
            count=len(back), first=worst.get("ts"), last=worst.get("ts"),
            evidence=worst.get("raw", "")[:200]))
    # large silent gaps in otherwise continuous per-source logs
    by_src: Dict[str, List[datetime]] = defaultdict(list)
    for e in events:
        if e.get("ts"):
            by_src[e.get("source", "")].append(e["ts"])
    for src, ts in by_src.items():
        if len(ts) < 50:
            continue
        ts.sort()
        span = (ts[-1] - ts[0]).total_seconds()
        avg = span / max(1, len(ts) - 1)
        biggest, at = 0.0, ts[0]
        for a, b in zip(ts, ts[1:]):
            d = (b - a).total_seconds()
            if d > biggest:
                biggest, at = d, a
        if biggest > max(6 * 3600, avg * 200):
            out.append(finding(
                "time_anomaly", "low", f"Logging gap of {biggest / 3600:.1f}h in {src}",
                "A long silence in a busy log may indicate deleted entries or a stopped logger.",
                count=1, first=at, last=at + timedelta(seconds=biggest)))
    return out
