from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from .identity_constants import __author__, __edition__, __version__, __website__
from .baseline_diff import baseline_path, diff_baseline, digest_counts, load_baseline, save_baseline
from .colour_design_system import C, color, no_color, plain
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .export import _jsonable_event, events_to_csv
from .filters_pipeline import Filters, load_events, sort_timeline
from .finding_model import DETECTIONS, iso
from .ingest import discover_files, is_packed, sniff_format
from .ioc import IOCSet, load_iocs
from .ip_helpers import geo_class
from .parsers_structured import parse_line
from .rendering import render_diff, render_findings, render_ingest, render_stats, render_timeline, timeline_line
from .report_actions import offer_export, offer_report_actions
from .save_clipboard import offer_save
from .session_state import Session, _COMMON_LOGS, _ensure_sources, _filter_kwargs, _readable, _run, resolve_sources
from .statistics import ascii_bars, compute_stats
from .time_parsing import parse_since
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, stamp, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


def module_sources() -> None:
    print_header("Log Sources")
    if Session.sources:
        section("Loaded")
        for p in Session.sources:
            try:
                sz = p.stat().st_size
            except OSError:
                sz = -1
            gz = " packed" if is_packed(p) else ""
            print(f"  │ {color(str(p), C.CYAN)}  {color(f'{sz:,} B{gz}', C.DIM)}")
    print()
    opts = {"1": "Add file(s)  (comma separated, globs ok)", "2": "Add directory (recursive scan)",
            "3": "Auto-detect system logs", "4": "Clear list", "B": "Back"}
    ch = menu_choice(opts)
    if ch == "1":
        raw = ask("File path(s)")
        if raw:
            new = resolve_sources([raw.strip("'\"")], [])
            for p in new:
                if _readable(p):
                    Session.sources.append(p); ok(f"Added {p}")
                else:
                    err(f"Not readable: {p}")
    elif ch == "2":
        raw = ask("Directory").strip("'\"")
        if raw:
            new = resolve_sources([], [raw])
            Session.sources.extend(p for p in new if p not in Session.sources)
            ok(f"{len(new)} log file(s) discovered.")
            for p in new[:20]:
                print(f"  │ {p}  {color(sniff_format(p), C.DIM)}")
    elif ch == "3":
        found = [Path(p) for p in _COMMON_LOGS if _readable(Path(p))]
        for d in ("/var/log",):
            if Path(d).is_dir():
                for p in discover_files(Path(d), recursive=False):
                    if _readable(p) and re.search(r"(auth|secure|syslog|messages)(\.\d+)?(\.gz)?$", p.name):
                        if p not in found:
                            found.append(p)
        if not found:
            warn("No readable system logs (you may need to run as root or be in group 'adm').")
        for p in found:
            if p not in Session.sources:
                Session.sources.append(p)
            ok(f"{p}")
    elif ch == "4":
        Session.sources = []
        ok("Source list cleared.")

def module_full() -> None:
    print_header("Full Analysis — all parsers & detections")
    rep = _run("all")
    if not rep:
        return
    render_ingest(rep)
    render_findings(rep["findings"], judged=rep["ingest"]["parsed"] > rep["ingest"]["loose"])
    render_stats(rep["stats"], brief=True)
    offer_report_actions(rep, "full")

def module_ssh() -> None:
    print_header("SSH / Auth / Privilege Analysis")
    rep = _run("ssh")
    if not rep:
        return
    render_ingest(rep)
    render_findings(rep["findings"], judged=rep["ingest"]["parsed"] > rep["ingest"]["loose"])
    st = rep["stats"]
    section("Auth actions")
    for ln in ascii_bars([(a, c) for a, c in st["actions"] if a not in ("message", "line")][:12]):
        print(ln)
    if st["top_fail_ips"]:
        section("Top failed-auth sources")
        for ln in ascii_bars([(f"{ip} [{geo_class(ip)}]", c) for ip, c in st["top_fail_ips"]]):
            print(ln)
    accepted = [e for e in rep["events"] if e.get("action") == "ssh_accepted"]
    if accepted:
        section(f"Successful logins ({len(accepted)})")
        rows = [[iso(e["ts"]), e.get("user", ""), e.get("ip", ""), e.get("method", ""),
                 geo_class(e.get("ip", ""))] for e in sort_timeline(accepted)[-20:]]
        table(["Time", "User", "IP", "Method", "Geo"], rows)
    offer_report_actions(rep, "ssh")

def module_web() -> None:
    print_header("Web Access / Error Log Analysis")
    rep = _run("web")
    if not rep:
        return
    render_ingest(rep)
    render_findings(rep["findings"], judged=rep["ingest"]["parsed"] > rep["ingest"]["loose"])
    st = rep["stats"]
    if st["status"]:
        section("Status codes")
        for ln in ascii_bars([(str(s), c) for s, c in st["status"]][:15]):
            print(ln)
    if st["top_uris"]:
        section("Top URIs")
        for ln in ascii_bars(st["top_uris"], label_w=44):
            print(ln)
    if st["top_bytes"]:
        section("Top bandwidth consumers")
        for ln in ascii_bars([(ip, b) for ip, b in st["top_bytes"] if b]):
            print(ln)
    offer_report_actions(rep, "web")

def module_ioc() -> None:
    print_header("IOC Matching — IPs / CIDRs / domains / hashes")
    if Session.iocs and len(Session.iocs):
        info(f"Loaded: {Session.iocs.summary()} from {', '.join(Session.iocs.sources) or 'manual'}")
    opts = {"1": "Load IOC file(s)", "2": "Add indicators manually", "3": "Run match now",
            "4": "Clear IOCs", "B": "Back"}
    ch = menu_choice(opts)
    if ch == "1":
        raw = ask("IOC file path(s), comma separated")
        if raw:
            try:
                new = load_iocs([x.strip().strip("'\"") for x in raw.split(",") if x.strip()])
            except ValueError as e:
                err(str(e)); return
            if Session.iocs is None:
                Session.iocs = new
            else:
                Session.iocs.ips |= new.ips; Session.iocs.nets += new.nets
                Session.iocs.domains |= new.domains; Session.iocs.hashes |= new.hashes
                Session.iocs.notes.update(new.notes); Session.iocs.sources += new.sources
            ok(f"IOCs now: {Session.iocs.summary()}")
    elif ch == "2":
        if Session.iocs is None:
            Session.iocs = IOCSet()
        raw = ask("Indicators (space/comma separated)")
        n = sum(1 for t in re.split(r"[\s,]+", raw) if t and Session.iocs.add(t, "manual"))
        ok(f"Added {n} indicator(s). Total: {Session.iocs.summary()}")
    elif ch == "3":
        if not Session.iocs or not len(Session.iocs):
            err("No IOCs loaded."); return
        rep = _run("all")
        if not rep:
            return
        render_ingest(rep)
        hits = [f for f in rep["findings"] if f["detection"] == "ioc_match"]
        render_findings(hits)
        offer_report_actions(dict(rep, findings=hits), "ioc")
    elif ch == "4":
        Session.iocs = None
        ok("IOCs cleared.")

def _edit_filters() -> None:
    f = Session.filters
    section("Current filters: " + f.describe())
    since = ask("Since (e.g. 2h, 7d, today, 2026-10-01 09:00 — '-' clears)",
                iso(f.since) if f.since else "")
    until = ask("Until ('-' clears)", iso(f.until) if f.until else "")
    host = ask("Host contains ('-' clears)", f.host)
    user = ask("User ('-' clears)", f.user)
    ip = ask("IP or CIDR ('-' clears)", f.ip)
    svc = ask("Service (sshd, sudo, web, cron … '-' clears)", f.service)
    grep = ask("Regex on message/URI ('-' clears)", f.grep.pattern if f.grep else "")
    clean = lambda v: "" if v == "-" else v
    s_dt = parse_since(clean(since)) if clean(since) else None
    u_dt = parse_since(clean(until)) if clean(until) else None
    if clean(since) and s_dt is None:
        warn(f"Could not parse since='{since}' — ignored.")
    if clean(until) and u_dt is None:
        warn(f"Could not parse until='{until}' — ignored.")
    try:
        Session.filters = Filters(since=s_dt, until=u_dt, host=clean(host), user=clean(user),
                                  ip=clean(ip), service=clean(svc), grep=clean(grep))
    except ValueError as e:
        err(f"{e} — filters not changed."); return
    ok("Filters: " + Session.filters.describe())

def module_timeline() -> None:
    print_header("Timeline — merged multi-file events")
    if confirm("Edit filters first?", not Session.filters.active()):
        _edit_filters()
    if not _ensure_sources():
        return
    events, stats = load_events(Session.sources, Filters(**_filter_kwargs(Session.filters)),
                                live=sys.stderr.isatty())
    ok(f"{len(events):,} event(s) from {len(stats.files)} file(s) after filters.")
    if not events:
        return
    raw = ask("Max rows to display", "200")
    limit = int(raw) if raw.isdigit() else 200
    tail = confirm("Show the most recent rows (tail) instead of the oldest?", True)
    render_timeline(events, max(1, limit), tail)
    rep = {"tool": "OLogX", "version": __version__, "generated": stamp(), "mode": "timeline",
           "filters": Session.filters.describe(), "ingest": stats.as_dict(), "events": events,
           "findings": [], "stats": compute_stats(events), "iocs": ""}
    Session.last = rep
    print()
    if input(color("  [»] Save timeline? [y/N]: ", C.YELLOW)).strip().lower() == "y":
        print(f"  {color('[1]', C.GREEN)}  TXT   {color('[2]', C.GREEN)}  CSV   {color('[3]', C.GREEN)}  JSON")
        fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
        tsn = datetime.now().strftime("%Y%m%d-%H%M%S")
        if fmt == "2":
            offer_save(events_to_csv(events), f"ologx-timeline-{tsn}.csv", ask_first=False)
        elif fmt == "3":
            offer_save(json.dumps([_jsonable_event(e) for e in sort_timeline(events)], indent=2,
                                  default=str), f"ologx-timeline-{tsn}.json", ask_first=False)
        else:
            offer_save("\n".join(timeline_line(e) for e in sort_timeline(events)),
                       f"ologx-timeline-{tsn}.txt", ask_first=False)

def module_filters() -> None:
    print_header("Filters (host / user / IP / service / time)")
    _edit_filters()

def module_stats() -> None:
    print_header("Statistics — top talkers, URIs, geo, hourly histogram")
    if not _ensure_sources():
        return
    events, stats = load_events(Session.sources, Filters(**_filter_kwargs(Session.filters)),
                                live=sys.stderr.isatty())
    st = compute_stats(events)
    render_stats(st)
    if st["daily"]:
        section("Daily volume")
        for ln in ascii_bars(list(st["daily"].items())[-14:]):
            print(ln)
    rep = {"tool": "OLogX", "version": __version__, "generated": stamp(), "mode": "stats",
           "filters": Session.filters.describe(), "ingest": stats.as_dict(), "events": events,
           "findings": [], "stats": st, "iocs": ""}
    offer_export(rep, "stats")

def module_baseline() -> None:
    print_header("Baseline / Diff — daily digest counts")
    opts = {"1": "Save / update baseline from current sources",
            "2": "Diff current sources against baseline",
            "3": "Show baseline contents", "B": "Back"}
    ch = menu_choice(opts)
    if ch in (None, "B"):
        return
    name = ask("Baseline name", "default")
    if ch == "3":
        b = load_baseline(str(baseline_path(name)))
        if b:
            rows = [[d, str(v.get("events", 0)), str(v.get("auth_fail", 0)), str(v.get("auth_ok", 0)),
                     str(v.get("http_4xx", 0)), str(v.get("probes", 0)), str(v.get("unique_ips", 0))]
                    for d, v in sorted(b["days"].items())[-30:]]
            table(["Day", "Events", "AuthFail", "AuthOK", "4xx", "Probes", "IPs"], rows)
        return
    if not _ensure_sources():
        return
    events, _ = load_events(Session.sources, Filters(**_filter_kwargs(Session.filters)),
                            live=sys.stderr.isatty())
    if ch == "1":
        if Session.filters.active():
            err("A baseline needs whole days — clear the filters first."); return
        p = save_baseline(events, name)
        if p:
            ok(f"Baseline saved → {color(str(p), C.CYAN)} ({len(digest_counts(events))} day(s))")
    elif ch == "2":
        b = load_baseline(str(baseline_path(name)))
        if not b:
            return
        d = diff_baseline(b, events)
        render_diff(d)
        if d["findings"]:
            print()
            offer_save(json.dumps(d, indent=2, default=str),
                       f"ologx-diff-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json")

def module_last() -> None:
    print_header("Last Report — export / clipboard")
    if not Session.last:
        warn("No analysis has been run yet in this session.")
        return
    rep = Session.last
    render_ingest(rep)
    render_findings(rep["findings"], limit=30, verbose=False)
    offer_report_actions(rep, rep.get("mode", "report"))

def module_parse_test() -> None:
    print_header("Parser Test — paste a log line")
    hint("Shows exactly how OLogX classifies a line. Empty line to finish.")
    while True:
        line = input(color("  [»] line: ", C.CYAN))
        if not line.strip():
            return
        ev = parse_line(line, "generic")
        if not ev:
            err("Unparsed.")
            continue
        for k, v in _jsonable_event(ev).items():
            if v not in ("", 0, None) and k != "msg":
                print(f"  │ {k:<10} {color(plain(v), C.CYAN)}")

def module_settings() -> None:
    while True:
        print_header("Settings")
        info(f"Config file: {_CONFIG_FILE}")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN):<{5 if no_color() else 14}}  {k:<17} {color(str(CONFIG[k]), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0.01 <= nv <= 1000:
                        raise ValueError("must be 0.01–1000")
                elif isinstance(cur, int):
                    nv = int(v)
                    if nv < (0 if k.startswith(("work_hours", "default_year")) else 1):
                        raise ValueError("too small")
                    if k.startswith("work_hours") and not 0 <= nv <= 24:
                        raise ValueError("hour must be 0–24")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OLogX")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Detections (MITRE ATT&CK)")
    for key, (name, tech) in DETECTIONS.items():
        print(f"  │ {name:<34} {color(tech, C.CYAN)}")
    print()
    section("Supported formats")
    for f in ("auth.log / secure / syslog / messages (RFC3164 + ISO8601)",
              "journalctl text & JSON export (-o short / short-iso / json)",
              "Apache / Nginx access — combined, common, vhost_combined",
              "Apache / Nginx error logs", "JSON lines, key=value, generic line logs",
              "Any of the above packed (.gz, .bz2, .xz) — streamed, never fully loaded"):
        print(f"  │ {color('•', C.GREEN)} {f}")
    print()
    hint("Geo classification is offline only: private / loopback / bogon / public.")
    hint("Analyze only logs you own or are authorized to investigate.")
