from __future__ import annotations

import csv
import html
import io
import json
import textwrap
from datetime import datetime
from typing import Any, Dict, List

from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .identity_constants import __author__, __edition__, __version__, __website__
from .analysis_driver import notes
from .colour_design_system import _strip_ansi
from .filters_pipeline import sort_timeline
from .finding_model import SEVERITIES, iso, sev_at_least
from .rendering import sev_summary, timeline_line
from .statistics import ascii_histogram
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# EXPORT (TXT / CSV / JSON / HTML)
# ═══════════════════════════════════════════════════════════════


def report_to_txt(rep: Dict[str, Any], include_timeline: bool = False) -> str:
    L: List[str] = []
    L.append("=" * 72)
    L.append(f" OLogX v{__version__} — {__edition__}   ({__website__})")
    L.append(f" Generated : {rep.get('generated', stamp())}")
    L.append(f" Mode      : {rep.get('mode')}   Filters: {rep.get('filters')}")
    ing = rep["ingest"]
    L.append(f" Files     : {len(ing['files'])}   Lines: {ing['lines']:,}   Parsed: {ing['parsed']:,}")
    st = rep["stats"]
    L.append(f" Range     : {st['first']} → {st['last']}   Events: {st['events']:,}")
    if rep.get("iocs"):
        L.append(f" IOCs      : {rep['iocs']}")
    L.extend(f" Note      : {n}" for n in notes(rep))
    L.append("=" * 72)
    cnt = sev_summary(rep["findings"])
    L.append(" Summary: " + "  ".join(f"{s.upper()}={cnt.get(s, 0)}" for s in SEVERITIES))
    L.append("")
    L.append("FINDINGS")
    L.append("-" * 72)
    for i, f in enumerate(rep["findings"], 1):
        L.append(f"{i:>3}. [{f['severity'].upper()}] {f['title']}")
        L.append(f"     detection={f['detection']} technique={f['technique']} count={f['count']}")
        if f.get("first"):
            L.append(f"     time: {f['first']} → {f['last']}")
        for k in ("ip", "user", "host"):
            if f.get(k):
                L.append(f"     {k}: {f[k]}")
        if f.get("detail"):
            L.extend("     " + x for x in textwrap.wrap(f["detail"], 66))
        if f.get("evidence"):
            L.append(f"     evidence: {f['evidence']}")
        if f.get("fix"):
            L.append(f"     fix: {f['fix']}")
    if not rep["findings"]:
        L.append("  (no findings)")
    L.append("")
    L.append("STATISTICS")
    L.append("-" * 72)
    for title, key in (("Top IPs", "top_ips"), ("Top failed-auth IPs", "top_fail_ips"),
                       ("Top URIs", "top_uris"), ("Top users", "top_users")):
        if st.get(key):
            L.append(f" {title}:")
            for k, c in st[key]:
                L.append(f"   {c:>8,}  {k}")
    L.append(" Geo: " + ", ".join(f"{k}={v}" for k, v in st.get("geo", {}).items()))
    L.append(" Hourly:")
    L.extend(_strip_ansi(x) for x in ascii_histogram(st["hourly"], 30))
    if include_timeline:
        L.append("")
        L.append("TIMELINE")
        L.append("-" * 72)
        L.extend(timeline_line(e) for e in sort_timeline(rep["events"]))
    L.append("")
    L.append(f"— end of report — {__author__} / {__website__}")
    return "\n".join(L)

_CSV_COLS = ["severity", "detection", "technique", "title", "ip", "user", "host", "count",
             "first", "last", "detail", "evidence", "fix"]

def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(_CSV_COLS)
    for f in rep["findings"]:
        w.writerow([f.get(c, "") for c in _CSV_COLS])
    return buf.getvalue()

def events_to_csv(events: List[Dict[str, Any]]) -> str:
    cols = ["ts", "source", "line", "host", "service", "kind", "action", "user", "ip", "port",
            "method", "uri", "status", "size", "ua", "msg"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for e in sort_timeline(events):
        w.writerow([iso(e.get(c)) if c == "ts" else e.get(c, "") for c in cols])
    return buf.getvalue()

def _jsonable_event(e: Dict[str, Any]) -> Dict[str, Any]:
    return {k: (iso(v) if isinstance(v, datetime) else v) for k, v in e.items() if k != "raw"}

def report_to_json(rep: Dict[str, Any], include_events: bool = False) -> str:
    out = {k: v for k, v in rep.items() if k != "events"}
    out["notes"] = notes(rep)
    out["severity_counts"] = dict(sev_summary(rep["findings"]))
    if include_events:
        out["events"] = [_jsonable_event(e) for e in sort_timeline(rep["events"])]
    return json.dumps(out, indent=2, default=str, ensure_ascii=False)

def report_to_html(rep: Dict[str, Any], include_events: bool = False) -> str:
    """Self-contained page; everything from the logs is escaped."""
    st, cnt = rep["stats"], sev_summary(rep["findings"])
    body = html_tiles([(s.capitalize(), cnt.get(s, 0), "") for s in SEVERITIES] + [("Events", f"{st['events']:,}", f"{len(rep['ingest']['files'])} file(s)"), ("Addresses", f"{st['unique_ips']:,}", "")])
    body += "".join(f"<p>{html.escape(n)}</p>" for n in notes(rep)) + html_search("Filter by address, user or text…")
    rows = [[(html_chip(f["severity"].upper(), f["severity"]), ""), f["title"], f["detail"], f["first"], f["last"], f["count"], f["technique"], f["evidence"], f["fix"]] for f in rep["findings"]]
    body += "<h2>Findings</h2>" + (html_table(["Severity", "Finding", "Detail", "First", "Last", "Count", "ATT&CK", "Evidence", "Fix"], rows, True) if rows else "<p>none</p>")
    for title, key in (("Most active addresses", "top_ips"), ("Failed logins by address", "top_fail_ips"), ("Users", "top_users"), ("Paths", "top_uris")):
        if st.get(key):
            body += html_bars(title, st[key])
    if any(st["hourly"].values()):
        body += html_bars("Events by hour", [(f"{h:02d}:00", n) for h, n in st["hourly"].items()])
    if include_events:
        events = sort_timeline(rep["events"])
        rows = [[iso(e["ts"]), e["source"], e["line"], e["service"] or e["kind"], e["action"], e["user"], e["ip"], f"{e['method']} {e['uri']} → {e['status']}" if e["kind"] == "http" else e["msg"]] for e in events[:20000]]
        body += "<h2>Timeline</h2>" + html_table(["Time", "File", "Line", "Service", "Action", "User", "Address", "Text"], rows, True)
        if len(events) > 20000:
            body += f"<p>{len(events) - 20000:,} more events, see JSON or CSV</p>"
    return html_page("OLogX", __version__, f"{__author__} · {__website__}", "Log analysis",
                     [("Generated", rep.get("generated", stamp())), ("Range", f"{st['first']} to {st['last']}"), ("Filters", rep.get("filters")), ("Mode", rep.get("mode"))], body)

def critical_digest(rep: Dict[str, Any], floor: str = "high") -> str:
    """Plain-text block of the most important findings (for clipboard / tickets)."""
    top = [f for f in rep["findings"] if sev_at_least(f["severity"], floor)]
    lines = [f"OLogX {__version__} — {len(top)} {floor}+ finding(s) — {stamp()}"]
    for f in top[:50]:
        lines.append(f"[{f['severity'].upper()}] {f['title']}"
                     + (f" ({f['first']})" if f.get("first") else ""))
    if len(lines) == 1:
        lines.append("No high or critical findings.")
    return "\n".join(lines)
