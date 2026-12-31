from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __author__, __edition__, __version__, __website__
from .analysis_driver import analyze, notes
from .baseline_diff import baseline_path, diff_baseline, load_baseline, save_baseline
from .colour_design_system import set_no_color
from .config import CONFIG, CONFIG_PROBLEMS
from .export import _jsonable_event, events_to_csv, report_to_csv, report_to_html, report_to_json, report_to_txt
from .filters_pipeline import Filters, sort_timeline
from .finding_model import SEVERITIES, sev_at_least
from .ioc import load_iocs
from .rendering import render_diff, render_findings, render_ingest, render_stats, render_timeline, timeline_line
from .save_clipboard import write_private
from .session_state import _readable, resolve_sources
from .time_parsing import parse_since

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OLogX --file /var/log/auth.log                 full analysis of one file
  OLogX --dir /var/log --since 24h               everything in the last day
  OLogX --file auth.log --ssh --fail-on high     CI / cron gate (exit 2)
  OLogX --file access.log.gz --web --json -o r.json
  OLogX --dir /var/log -o report.html            the format follows the file name
  OLogX --dir ./case42 --ioc bad_ips.txt         IOC sweep
  OLogX --file auth.log --timeline --ip 203.0.113.0/24
  OLogX --file auth.log --stats
  OLogX --file auth.log --save-baseline          update ~/OLogX/baselines/default.json
  OLogX --file auth.log --diff default           report spikes vs baseline
  journalctl -o short-iso > j.txt && OLogX --file j.txt

exit codes: 0 ok · 1 error or nothing that could be judged · 2 --fail-on threshold reached or wrong option · 130 interrupted
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            write_private(p, text)
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt_from_out(out: Optional[str], fmt: Optional[str], as_json: bool) -> str:
    if as_json:
        return "json"
    if fmt:
        return fmt
    if out:
        ext = Path(out).suffix.lower()
        return {".json": "json", ".csv": "csv", ".html": "html", ".htm": "html"}.get(ext, "txt")
    return "screen"

def _report(rep: Dict[str, Any], fmt: str, events: bool) -> str:
    if fmt == "json":
        return report_to_json(rep, include_events=events)
    if fmt == "csv":
        return report_to_csv(rep)
    if fmt == "html":
        return report_to_html(rep, include_events=events)
    return report_to_txt(rep, include_timeline=events)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OLogX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"OLogX — security log analyzer / SIEM-lite ({__edition__}, {__website__})")
    src = parser.add_argument_group("sources")
    src.add_argument("-f", "--file", action="append", default=[], metavar="FILE",
                     help="log file (repeatable, comma list, globs, .gz .bz2 .xz ok)")
    src.add_argument("-d", "--dir", action="append", default=[], metavar="DIR",
                     help="directory to scan for logs (recursive)")
    src.add_argument("--no-recursive", action="store_true", help="do not descend into sub-dirs")
    src.add_argument("--format", dest="log_format", default="auto",
                     choices=["auto", "syslog", "access", "weberror", "json", "kv", "generic"],
                     help="force a log format (default: auto-sniff per file)")
    mode = parser.add_argument_group("mode")
    mode.add_argument("--ssh", action="store_true", help="auth/sudo/su/cron/PAM only")
    mode.add_argument("--web", action="store_true", help="web access/error logs only")
    mode.add_argument("--ioc", action="append", default=[], metavar="FILE",
                      help="IOC list (IPs, CIDRs, domains, hashes); repeatable")
    mode.add_argument("--timeline", action="store_true", help="print merged timeline")
    mode.add_argument("--stats", action="store_true", help="print statistics + histogram")
    mode.add_argument("--save-baseline", nargs="?", const="default", metavar="NAME",
                      help="merge daily digests into baseline NAME")
    mode.add_argument("--diff", metavar="NAME|FILE", help="diff against a baseline")
    flt = parser.add_argument_group("filters")
    flt.add_argument("--since", help="relative (30m, 24h, 7d) or absolute time")
    flt.add_argument("--until", help="upper time bound")
    flt.add_argument("--host", default="", help="host contains")
    flt.add_argument("--user", default="", help="exact user")
    flt.add_argument("--ip", default="", help="IP or CIDR")
    flt.add_argument("--service", default="", help="service contains (sshd, sudo, web …)")
    flt.add_argument("--grep", default="", help="regex on message / URI")
    out = parser.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="JSON output")
    out.add_argument("--out-format", choices=["txt", "csv", "json", "html"], help="report format")
    out.add_argument("-o", "--output", help="write report to file")
    out.add_argument("--events", action="store_true", help="include events in JSON / HTML, timeline in TXT")
    out.add_argument("--min-severity", choices=SEVERITIES, default="info",
                     help="hide findings below this level")
    out.add_argument("--fail-on", choices=SEVERITIES[:-1], metavar="SEV",
                     help="exit 2 if any finding ≥ SEV (critical|high|medium|low)")
    out.add_argument("--limit", type=int, default=200, help="max rows on screen")
    out.add_argument("--threshold", type=int, help="brute-force threshold override")
    out.add_argument("--window", type=int, help="brute-force window (s) override")
    out.add_argument("-q", "--quiet", action="store_true", help="findings only")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OLogX {__version__} — {__edition__} ({__author__}, {__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if not args.file and not args.dir:
        parser.error("no source: give --file or --dir")
    for name, low in (("threshold", 2), ("window", 10), ("limit", 1)):
        if getattr(args, name) is not None and getattr(args, name) < low:
            parser.error(f"--{name} must be at least {low}")
    if args.threshold:
        CONFIG["bf_threshold"] = args.threshold
    if args.window:
        CONFIG["bf_window"] = args.window
    since = parse_since(args.since) if args.since else None
    until = parse_since(args.until) if args.until else None
    if args.since and since is None or args.until and until is None:
        parser.error("cannot read the time of --since or --until (30m, 24h, 7d, today, 2026-10-01, \"2026-10-01 09:00\")")
    try:
        filters = Filters(since=since, until=until, host=args.host, user=args.user, ip=args.ip,
                          service=args.service, grep=args.grep)
        iocs = load_iocs(args.ioc) if args.ioc else None
    except ValueError as e:
        parser.error(str(e))
    if args.save_baseline and (filters.active() or args.ssh or args.web):
        parser.error("--save-baseline needs whole days: leave out filters, --ssh and --web")
    for problem in CONFIG_PROBLEMS:
        print(f"[!] {problem}", file=sys.stderr)

    paths = resolve_sources(args.file, args.dir, not args.no_recursive)
    if not paths:
        print("[ERROR] no readable log files found", file=sys.stderr)
        return 1
    missing = [p for p in paths if not _readable(p)]
    for p in missing:
        print(f"[WARN] skipping unreadable {p}", file=sys.stderr)
    paths = [p for p in paths if p not in missing]
    unread = bool(missing)
    if not paths:
        return 1

    which = "ssh" if args.ssh and not args.web else "web" if args.web and not args.ssh else "all"
    fmt = _fmt_from_out(args.output, args.out_format, args.json)
    live = sys.stderr.isatty() and fmt == "screen" and not args.quiet

    rep = analyze(paths, filters, iocs, which, live=live, fmt=args.log_format)
    everything = list(rep["findings"])
    rep["findings"] = [f for f in rep["findings"] if sev_at_least(f["severity"], args.min_severity)]
    ing = rep["ingest"]
    judged = ing["parsed"] > ing["loose"]
    rc = 0

    if args.save_baseline:
        p = save_baseline(rep["events"], args.save_baseline)
        if not p:
            return 1
        print(f"[+] baseline saved: {p}", file=sys.stderr)
    if args.diff:
        bp = args.diff if Path(args.diff).expanduser().is_file() else str(baseline_path(args.diff))
        base = load_baseline(bp)
        if not base:
            return 1
        d = diff_baseline(base, rep["events"])
        everything += d["findings"]
        rep["findings"] += [f for f in d["findings"] if sev_at_least(f["severity"], args.min_severity)]
        if not d["baseline_days"]:
            print("[ERROR] the baseline holds no other days to compare with", file=sys.stderr)
            return 1
        if fmt == "json":
            rc = _emit(json.dumps(d, indent=2, default=str), args.output)
        elif args.output:
            rc = _emit(_report(rep, fmt, args.events), args.output)
        else:
            render_diff(d)
    elif args.timeline:
        if fmt == "json":
            rc = _emit(json.dumps([_jsonable_event(e) for e in sort_timeline(rep["events"])],
                                  indent=2, default=str), args.output)
        elif fmt == "csv":
            rc = _emit(events_to_csv(rep["events"]), args.output)
        elif fmt == "html":
            rc = _emit(report_to_html(rep, include_events=True), args.output)
        elif args.output:
            rc = _emit("\n".join(timeline_line(e) for e in sort_timeline(rep["events"])), args.output)
        else:
            render_timeline(rep["events"], args.limit, tail=False)
    elif args.stats and fmt == "screen":
        render_ingest(rep)
        render_stats(rep["stats"])
    elif fmt != "screen":
        rc = _emit(_report(rep, fmt, args.events), args.output)
    else:
        if not args.quiet:
            render_ingest(rep)
        render_findings(rep["findings"], limit=args.limit, verbose=not args.quiet, judged=judged)
        if args.stats or not args.quiet:
            render_stats(rep["stats"], brief=not args.stats)
        print()

    if args.fail_on:
        bad = [f for f in everything if sev_at_least(f["severity"], args.fail_on)]
        if bad:
            print(f"[FAIL] {len(bad)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            return 2
    if fmt != "screen" or args.quiet:
        for note in notes(rep):
            print(f"[!] {note}", file=sys.stderr)
    # an empty log is no fault, one that was not understood or not read is
    if ing["parsed"] and not judged or ing["errors"] or unread:
        rc = rc or 1
    return rc
