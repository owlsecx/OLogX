from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .identity_constants import __version__
from .config import CONFIG, _BASELINE_DIR
from .detect_auth import _repeat, login_attempts
from .detect_web import _SENSITIVE_RE
from .finding_model import finding
from .ui_primitives import err, stamp

# ═══════════════════════════════════════════════════════════════
# BASELINE / DIFF (daily digests)
# ═══════════════════════════════════════════════════════════════


def digest_counts(events: List[Dict[str, Any]]) -> Dict[str, Dict[str, int]]:
    """Per-day counters for key security metrics."""
    days: Dict[str, Counter] = defaultdict(Counter)
    ip_sets: Dict[str, Set[str]] = defaultdict(set)
    attempts = {id(ev) for ev in login_attempts(events)}
    for ev in events:
        ts = ev.get("ts")
        if not ts:
            continue
        d = ts.strftime("%Y-%m-%d")
        c = days[d]
        c["events"] += 1
        act = ev.get("action", "")
        if id(ev) in attempts:
            c["auth_fail"] += _repeat(ev)
        elif act == "ssh_accepted":
            c["auth_ok"] += 1
        elif act == "sudo_cmd":
            c["sudo"] += 1
        elif act == "sudo_fail":
            c["sudo_fail"] += 1
        elif act in ("user_add", "group_member"):
            c["account_changes"] += 1
        if ev.get("kind") == "http":
            c["http"] += 1
            s = ev.get("status") or 0
            if 400 <= s < 500:
                c["http_4xx"] += 1
            elif s >= 500:
                c["http_5xx"] += 1
            if s >= 400 and _SENSITIVE_RE.search(ev.get("uri") or ""):
                c["probes"] += 1
        if ev.get("ip"):
            ip_sets[d].add(ev["ip"])
    out: Dict[str, Dict[str, int]] = {}
    for d, c in days.items():
        c["unique_ips"] = len(ip_sets[d])
        out[d] = dict(c)
    return dict(sorted(out.items()))

def baseline_path(name: str = "default") -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "default"
    return _BASELINE_DIR / f"{safe}.json"

def save_baseline(events: List[Dict[str, Any]], name: str = "default",
                  path: Optional[str] = None) -> Optional[Path]:
    """Merge today's digests into the baseline file (keeps last 90 days)."""
    p = Path(path).expanduser() if path else baseline_path(name)
    data: Dict[str, Any] = {"tool": "OLogX", "version": __version__, "days": {}}
    if p.exists():
        old = load_baseline(str(p))
        if old is None:                         # do not write over what cannot be read
            return None
        data = old
    days = data.setdefault("days", {})
    days.update(digest_counts(events))
    for k in sorted(days)[:-90]:
        days.pop(k, None)
    data["updated"] = stamp()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Cannot write baseline: {e}")
        return None

def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    try:
        d = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        if isinstance(d, dict) and isinstance(d.get("days"), dict) and all(isinstance(v, dict) and all(isinstance(n, int) for n in v.values()) for v in d["days"].values()):
            return d
        err("Not an OLogX baseline file.")
    except (OSError, ValueError) as e:
        err(f"Cannot read baseline: {e}")
    return None

def diff_baseline(base: Dict[str, Any], events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compare the current digest against the baseline mean per metric."""
    factor = float(CONFIG.get("spike_factor", 3.0))
    cur_days = digest_counts(events)
    base_days = {d: v for d, v in base.get("days", {}).items() if d not in cur_days}
    metrics: Set[str] = set()
    for v in list(base_days.values()) + list(cur_days.values()):
        metrics.update(v)
    means: Dict[str, float] = {}
    for m in metrics:
        vals = [v.get(m, 0) for v in base_days.values()]
        means[m] = sum(vals) / len(vals) if vals else 0.0
    rows: List[Dict[str, Any]] = []
    spikes: List[Dict[str, Any]] = []
    for d, v in cur_days.items():
        for m in sorted(metrics):
            cur = v.get(m, 0)
            mean = means.get(m, 0.0)
            ratio = (cur / mean) if mean else (float("inf") if cur else 1.0)
            row = {"day": d, "metric": m, "current": cur, "baseline": round(mean, 1),
                   "ratio": None if ratio == float("inf") else round(ratio, 2)}
            rows.append(row)
            if base_days and cur >= 5 and ratio >= factor:
                spikes.append(row)
    findings = []
    for s in spikes:
        sev = "high" if s["metric"] in ("auth_fail", "account_changes", "sudo_fail", "probes") else "medium"
        findings.append(finding(
            "baseline_spike", sev,
            f"{s['day']}: {s['metric']} = {s['current']} vs baseline {s['baseline']}",
            f"×{s['ratio'] if s['ratio'] is not None else '∞'} (spike factor {factor}).",
            count=s["current"]))
    return {"baseline_days": len(base_days), "current_days": list(cur_days), "rows": rows,
            "spikes": spikes, "findings": findings}
