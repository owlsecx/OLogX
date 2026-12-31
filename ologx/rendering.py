from __future__ import annotations

import sys
import textwrap
from collections import Counter
from typing import Any, Dict, List

from .analysis_driver import notes
from .colour_design_system import C, color, terminal_width
from .filters_pipeline import sort_timeline
from .finding_model import SEVERITIES, _SEV_COLOR, iso, sev_label
from .ip_helpers import geo_class
from .statistics import ascii_bars, ascii_histogram
from .ui_primitives import hint, ok, section, table, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


def render_ingest(rep: Dict[str, Any]) -> None:
    ing = rep["ingest"]
    section("Ingest")
    print(f"  │ Files      : {color(str(len(ing['files'])), C.CYAN)}  "
          + color(", ".join(f"{k}×{v}" for k, v in ing["formats"].items()), C.DIM))
    parsed = color(format(ing["parsed"], ","), C.GREEN)
    print(f"  │ Lines      : {ing['lines']:,}  parsed {parsed}  unparsed {ing['unparsed']:,}"
          f"  ({ing['bytes'] / 1048576:.1f} MiB, {ing['seconds']}s)")
    print(f"  │ Events kept: {color(format(len(rep['events']), ','), C.CYAN)}  filters: {rep['filters']}")
    st = rep["stats"]
    if st["first"]:
        print(f"  │ Time range : {st['first']} → {st['last']}")
    if rep.get("iocs"):
        print(f"  │ IOCs       : {rep['iocs']}")
    for note in notes(rep):
        warn(note, sys.stdout)

def sev_summary(findings: List[Dict[str, Any]]) -> Counter:
    return Counter(f["severity"] for f in findings)

def render_findings(findings: List[Dict[str, Any]], limit: int = 200, verbose: bool = True, judged: bool = True) -> None:
    section(f"Findings ({len(findings)})")
    if not findings:
        if judged:
            ok("No suspicious activity detected with the current thresholds.")
        else:
            warn("Nothing could be judged.", sys.stdout)
        return
    cnt = sev_summary(findings)
    print("  │ " + "  ".join(color(f"{s.upper()}:{cnt.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES))
    print("  │")
    for f in findings[:limit]:
        print(f"  │ {sev_label(f['severity'])} {color(f['title'], C.WHITE)}")
        if verbose:
            meta = []
            if f.get("technique"):
                meta.append(f["technique"])
            if f.get("first"):
                meta.append(f["first"] + (f" → {f['last']}" if f.get("last") and f["last"] != f["first"] else ""))
            if f.get("host"):
                meta.append(f"host={f['host']}")
            if meta:
                print("  │     " + color(" │ ".join(meta), C.DIM))
            if f.get("detail"):
                for ln in textwrap.wrap(f["detail"], max(40, min(terminal_width(), 110) - 10)):
                    print("  │     " + color(ln, C.DIM))
            if f.get("fix"):
                print("  │     " + color("→ " + f["fix"], C.BLUE))
    if len(findings) > limit:
        hint(f"{len(findings) - limit} more finding(s) — export the report to see all.")

def render_stats(st: Dict[str, Any], brief: bool = False) -> None:
    section("Overview")
    print(f"  │ Events {st['events']:,}  │ unique IPs {st['unique_ips']:,}  │ users {st['unique_users']:,}")
    if st["geo"]:
        print("  │ Geo (offline) : " + "  ".join(
            f"{k}={color(str(v), C.CYAN)}" for k, v in sorted(st["geo"].items(), key=lambda x: -x[1])))
    if st["status_class"]:
        print("  │ HTTP status   : " + "  ".join(
            f"{k}={color(str(v), C.RED if k in ('4xx', '5xx') else C.GREEN)}"
            for k, v in sorted(st["status_class"].items())))
    section("Top talkers (IP)")
    for ln in ascii_bars([(f"{ip} [{geo_class(ip)}]", c) for ip, c in st["top_ips"]]):
        print(ln)
    if st["top_fail_ips"]:
        section("Top failed-auth sources")
        for ln in ascii_bars(st["top_fail_ips"]):
            print(ln)
    if brief:
        return
    if st["top_uris"]:
        section("Top URIs")
        for ln in ascii_bars(st["top_uris"], label_w=44):
            print(ln)
    if st["top_users"]:
        section("Top users")
        for ln in ascii_bars(st["top_users"]):
            print(ln)
    if st["top_ua"]:
        section("Top User-Agents")
        for ln in ascii_bars(st["top_ua"][:6], label_w=50):
            print(ln)
    section("Services")
    for ln in ascii_bars(st["services"]):
        print(ln)
    section("Hourly histogram  " + color("(cyan = work hours, magenta = off hours)", C.DIM))
    for ln in ascii_histogram(st["hourly"]):
        print(ln)

def render_timeline(events: List[Dict[str, Any]], limit: int = 200, tail: bool = False) -> None:
    evs = sort_timeline(events)
    if tail:
        evs = evs[-limit:]
    section(f"Timeline ({len(events):,} events{', last ' + str(limit) if tail else ''})")
    shown = 0
    for ev in evs:
        if shown >= limit:
            hint(f"{len(evs) - limit:,} more — narrow filters or export.")
            break
        print("  │ " + timeline_line(ev, colored=True))
        shown += 1

_ACTION_CLR = {
    "ssh_failed": C.RED, "ssh_invalid_user": C.RED, "ssh_maxauth": C.RED, "pam_failure": C.RED,
    "ssh_accepted": C.GREEN, "sudo_cmd": C.YELLOW, "sudo_fail": C.ORANGE, "su_ok": C.YELLOW,
    "su_fail": C.ORANGE, "user_add": C.MAGENTA, "group_member": C.MAGENTA, "cron_cmd": C.BLUE,
}

def timeline_line(ev: Dict[str, Any], colored: bool = False) -> str:
    """Shortened for the screen (colored), complete for a file"""
    cut = lambda text, n: text if not colored or len(text) <= n else text[:n - 1] + "…"
    ts = iso(ev.get("ts")) or "????-??-?? ??:??:??"
    svc = (ev.get("service") or ev.get("kind") or "?")
    act = ev.get("action") or ""
    if ev.get("kind") == "http":
        what = f"{ev.get('ip') or '-'} {ev.get('method') or ''} {cut(ev.get('uri', ''), 70)} → {ev.get('status') or '-'}"
    else:
        bits = [act]
        if ev.get("user"):
            bits.append(f"user={ev['user']}")
        if ev.get("target"):
            bits.append(f"as={ev['target']}")
        if ev.get("ip"):
            bits.append(f"ip={ev['ip']}")
        if ev.get("cmd"):
            bits.append(f"cmd={cut(ev['cmd'], 60)}")
        if act in ("message", "line", "record", "ssh_other") and ev.get("msg"):
            bits.append(cut(ev["msg"], 80))
        what = " ".join(bits)
    line = f"{ts}  {svc:<8} {cut(ev.get('host') or '', 14):<14} {what}"
    if colored:
        clr = _ACTION_CLR.get(act)
        if ev.get("kind") == "http":
            s = ev.get("status") or 0
            clr = C.RED if s >= 500 else C.ORANGE if s >= 400 else None
        return color(line, clr) if clr else line
    return line

def render_diff(d: Dict[str, Any]) -> None:
    section(f"Baseline diff — {d['baseline_days']} baseline day(s) vs {len(d['current_days'])} current")
    if not d["baseline_days"]:
        warn("Baseline has no days outside the current window — nothing to compare.", sys.stdout)
    rows = []
    for r in d["rows"]:
        spike = r in d["spikes"]
        ratio = "∞" if r["ratio"] is None else f"×{r['ratio']}"
        rows.append([r["day"], r["metric"], str(r["current"]), str(r["baseline"]),
                     color(ratio, C.RED + C.BOLD) if spike else ratio])
    if rows:
        table(["Day", "Metric", "Current", "Baseline", "Ratio"], rows)
    print()
    if d["spikes"]:
        render_findings(d["findings"], verbose=False)
    else:
        ok("No spikes above the configured factor.")
