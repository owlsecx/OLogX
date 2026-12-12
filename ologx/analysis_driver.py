from __future__ import annotations

import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __version__
from .config import CONFIG
from .detect_auth import detect_auth, detect_priv
from .detect_time import detect_time
from .detect_web import detect_web
from .filters_pipeline import Filters, SSH_KINDS, WEB_KINDS, load_events
from .finding_model import _SEV_RANK, finding, sev_at_least
from .ioc import IOCSet, match_iocs
from .statistics import compute_stats
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# ANALYSIS DRIVER
# ═══════════════════════════════════════════════════════════════


def run_detections(events: List[Dict[str, Any]], iocs: Optional[IOCSet] = None,
                   which: str = "all") -> List[Dict[str, Any]]:
    """Run every detector, isolating failures so one bug never kills a run."""
    found: List[Dict[str, Any]] = []
    plan = []
    if which in ("all", "ssh"):
        plan += [("auth", detect_auth), ("priv", detect_priv)]
    if which in ("all", "web"):
        plan += [("web", detect_web)]
    plan += [("time", detect_time)]
    for name, fn in plan:
        try:
            found.extend(fn(events))
        except Exception as e:
            found.append(finding("time_anomaly", "info", f"Detector '{name}' failed: {e}",
                                 traceback.format_exc(limit=2)[-300:]))
    if iocs is not None and len(iocs):
        try:
            found.extend(match_iocs(events, iocs))
        except Exception as e:
            found.append(finding("ioc_match", "info", f"IOC matcher failed: {e}"))
    if not CONFIG.get("show_low", True):
        found = [f for f in found if sev_at_least(f["severity"], "medium")]
    found.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f.get("first") or "", f["title"]))
    return found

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
