from __future__ import annotations

import glob as _glob
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .analysis_driver import analyze
from .filters_pipeline import Filters
from .ingest import discover_files
from .ioc import IOCSet
from .ui_primitives import confirm, err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# SESSION STATE
# ═══════════════════════════════════════════════════════════════


class Session:
    sources: List[Path] = []
    iocs: Optional[IOCSet] = None
    last: Optional[Dict[str, Any]] = None
    filters: Filters = Filters()

_COMMON_LOGS = [
    "/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages",
    "/var/log/nginx/access.log", "/var/log/nginx/error.log",
    "/var/log/apache2/access.log", "/var/log/apache2/error.log",
    "/var/log/httpd/access_log", "/var/log/httpd/error_log",
]

def resolve_sources(files: List[str], dirs: List[str], recursive: bool = True) -> List[Path]:
    out: List[Path] = []
    seen: Set[str] = set()
    for f in files:
        for part in str(f).split(","):
            part = part.strip()
            if not part:
                continue
            p = Path(part).expanduser()
            if any(ch in part for ch in "*?["):
                matches = [Path(x) for x in sorted(_glob.glob(str(p)))]
            else:
                matches = [p]
            for m in matches:
                k = str(m.resolve()) if m.exists() else str(m)
                if k not in seen:
                    seen.add(k)
                    out.append(m)
    for d in dirs:
        dp = Path(d).expanduser()
        if not dp.is_dir():
            err(f"Not a directory: {dp}")
            continue
        for m in discover_files(dp, recursive):
            k = str(m.resolve())
            if k not in seen:
                seen.add(k)
                out.append(m)
    return out

def _readable(p: Path) -> bool:
    try:
        return p.is_file() and os.access(p, os.R_OK)
    except OSError:
        return False

def _ensure_sources() -> bool:
    if Session.sources:
        return True
    warn("No log sources loaded yet.")
    found = [Path(p) for p in _COMMON_LOGS if _readable(Path(p))]
    if found:
        info("Readable system logs found: " + ", ".join(str(p) for p in found))
        if confirm("Use these?", True):
            Session.sources = found
            return True
    from .interactive_modules import module_sources  # local import avoids import cycle
    module_sources()
    return bool(Session.sources)

def _run(which: str = "all") -> Optional[Dict[str, Any]]:
    if not _ensure_sources():
        return None
    info(f"Analyzing {len(Session.sources)} file(s) — streaming …")
    t0 = time.time()
    try:
        rep = analyze(Session.sources, Filters(**_filter_kwargs(Session.filters)), Session.iocs,
                      which, live=sys.stderr.isatty())
    except MemoryError:
        err("Out of memory — lower 'max_events' in Settings or add filters.")
        return None
    Session.last = rep
    ok(f"Done in {time.time() - t0:.2f}s — {len(rep['events']):,} events, "
       f"{len(rep['findings'])} finding(s).")
    return rep

def _filter_kwargs(f: Filters) -> Dict[str, Any]:
    return {"since": f.since, "until": f.until, "host": f.host, "user": f.user, "ip": f.ip,
            "service": f.service, "kinds": set(f.kinds) if f.kinds else None,
            "grep": f.grep.pattern if f.grep else ""}

# ═══════════════════════════════════════════════════════════════
