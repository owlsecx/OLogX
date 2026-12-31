from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __version__
from .config import CONFIG
from .detect_auth import detect_auth, detect_priv
from .detect_time import detect_time
from .detect_web import detect_web
from .filters_pipeline import Filters, SSH_KINDS, WEB_KINDS, load_events, sort_timeline
from .finding_model import _SEV_RANK, sev_at_least
from .ioc import IOCSet, match_iocs
from .statistics import compute_stats
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# ANALYSIS DRIVER
# ═══════════════════════════════════════════════════════════════


def run_detections(events: List[Dict[str, Any]], iocs: Optional[IOCSet] = None,
                   which: str = "all") -> List[Dict[str, Any]]:
    """Run every detector that belongs to the mode."""
    found: List[Dict[str, Any]] = []
    plan = []
    if which in ("all", "ssh"):
        plan += [("auth", detect_auth), ("priv", detect_priv)]
    if which in ("all", "web"):
        plan += [("web", detect_web)]
    plan += [("time", detect_time)]
    # several files, or a rotated one named after the newer, are one story only in the order of time
    events = sort_timeline(events)
    for _name, fn in plan:
        found.extend(fn(events))
    if iocs is not None and len(iocs):
        found.extend(match_iocs(events, iocs))
    if not CONFIG.get("show_low", True):
        found = [f for f in found if sev_at_least(f["severity"], "medium")]
    found.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f.get("first") or "", f["title"]))
    return found

def notes(rep: Dict[str, Any]) -> List[str]:
    """What a reader must know before trusting an empty list of findings."""
    ing, out = rep["ingest"], list(rep["ingest"]["errors"])
    if not ing["parsed"]:
        out.append("No line was read, so nothing can be said.")
    elif ing["loose"] == ing["parsed"]:
        out.append("No line has a format known here, so nothing can be said.")
    elif ing["loose"]:
        out.append(f"{ing['loose']:,} of {ing['parsed']:,} lines have no known format and were only searched for addresses and failed logins.")
    if ing["truncated"]:
        out.append(f"Stopped after {CONFIG['max_events']:,} events (setting max_events): later lines were not read.")
    if ing["no_time"]:
        out.append(f"{ing['no_time']:,} lines without a readable time were left out by the time filter.")
    if ing["year_assumed"]:
        out.append(f"{ing['year_assumed']:,} lines carry no year; the latest possible one was taken (setting default_year).")
    return out

def analyze(paths: List[Path], flt: Optional[Filters] = None, iocs: Optional[IOCSet] = None,
            which: str = "all", live: bool = False, fmt: str = "auto") -> Dict[str, Any]:
    if flt is None:
        flt = Filters()
    if which == "ssh" and not flt.kinds:
        flt.kinds = SSH_KINDS | {"generic", "structured"}
    elif which == "web" and not flt.kinds:
        flt.kinds = WEB_KINDS
    events, stats = load_events(paths, flt, fmt=fmt, live=live)
    findings = run_detections(events, iocs, which)
    return {
        "tool": "OLogX", "version": __version__, "generated": stamp(),
        "filters": flt.describe(), "mode": which,
        "ingest": stats.as_dict(), "events": events, "findings": findings,
        "stats": compute_stats(events), "iocs": iocs.summary() if iocs else "",
    }
