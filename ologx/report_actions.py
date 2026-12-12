from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from .colour_design_system import C, color
from .export import critical_digest, events_to_csv, report_to_csv, report_to_json, report_to_txt
from .finding_model import sev_at_least
from .save_clipboard import offer_clipboard, offer_save
from .ui_primitives import info

# ═══════════════════════════════════════════════════════════════
# REPORT ACTIONS
# ═══════════════════════════════════════════════════════════════


def offer_export(rep: Optional[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not rep:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT   {color('(findings + stats)', C.DIM)}")
    print(f"  {color('[2]', C.GREEN)}  CSV   {color('(findings)', C.DIM)}")
    print(f"  {color('[3]', C.GREEN)}  JSON  {color('(full report)', C.DIM)}")
    print(f"  {color('[4]', C.GREEN)}  TXT   {color('(report + full timeline)', C.DIM)}")
    print(f"  {color('[5]', C.GREEN)}  CSV   {color('(timeline events)', C.DIM)}")
    print(f"  {color('[6]', C.GREEN)}  JSON  {color('(report + events)', C.DIM)}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"ologx-{label or 'report'}-{ts}"
    if fmt == "2":
        data, ext = report_to_csv(rep), ".csv"
    elif fmt == "3":
        data, ext = report_to_json(rep), ".json"
    elif fmt == "4":
        data, ext = report_to_txt(rep, include_timeline=True), "-timeline.txt"
    elif fmt == "5":
        data, ext = events_to_csv(rep["events"]), "-events.csv"
    elif fmt == "6":
        data, ext = report_to_json(rep, include_events=True), "-full.json"
    else:
        data, ext = report_to_txt(rep), ".txt"
    offer_save(data, base + ext, ask_first=False)

def offer_report_actions(rep: Optional[Dict[str, Any]], label: str = "") -> None:
    if not rep:
        return
    offer_export(rep, label)
    crit = [f for f in rep["findings"] if sev_at_least(f["severity"], "high")]
    if crit:
        print()
        info(f"{len(crit)} high/critical finding(s) can be copied as a digest.")
        offer_clipboard(critical_digest(rep))
