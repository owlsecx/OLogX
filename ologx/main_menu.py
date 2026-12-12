from __future__ import annotations

import sys
import time
import traceback

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_baseline, module_filters, module_full, module_ioc, module_last, module_parse_test, module_settings, module_sources, module_ssh, module_stats, module_timeline, module_web
from .session_state import Session
from .ui_primitives import err, hint, info, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Log Sources",         "add files / dirs / auto-detect"),
    ("2",  C.GREEN,   "Full Analysis",       "all parsers + all detections"),
    ("3",  C.CYAN,    "SSH / Auth / sudo",   "brute-force, spray, success-after-fail"),
    ("4",  C.CYAN,    "Web Logs",            "scanners, probes, attacks, spikes"),
    ("5",  C.CYAN,    "IOC Matching",        "IP / CIDR / domain / hash lists"),
    ("6",  C.MAGENTA, "Timeline",            "merged, sorted, filtered events"),
    ("7",  C.MAGENTA, "Statistics",          "top talkers, URIs, geo, histogram"),
    ("8",  C.MAGENTA, "Baseline / Diff",     "daily digests & spike report"),
    ("9",  C.BLUE,    "Filters",             "host / user / IP / service / since"),
    ("10", C.BLUE,    "Last Report",         "export TXT/CSV/JSON, clipboard"),
    ("11", C.BLUE,    "Parser Test",         "see how a line is classified"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, windows, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version, detections, formats"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_sources,
    "2":  module_full,
    "3":  module_ssh,
    "4":  module_web,
    "5":  module_ioc,
    "6":  module_timeline,
    "7":  module_stats,
    "8":  module_baseline,
    "9":  module_filters,
    "10": module_last,
    "11": module_parse_test,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        if Session.sources:
            info(f"Sources: {len(Session.sources)} file(s)   Filters: {Session.filters.describe()}"
                 + (f"   IOCs: {len(Session.iocs)}" if Session.iocs else ""))
            print()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:      # never crash the menu
                err(f"Unexpected error: {e}")
                hint("Please report with the traceback below to " + __website__)
                traceback.print_exc(limit=3)
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
