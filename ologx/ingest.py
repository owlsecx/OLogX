from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import re
import time
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .config import CONFIG
from .parsers_structured import _KV_RE
from .parsers_syslog import _ISO_SYSLOG_RE, _SYSLOG_RE
from .parsers_web import _ACCESS_RE, _APACHE_ERR_RE, _NGINX_ERR_RE
from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# INGEST — STREAMING READERS (plain, gzip, bzip2, xz)
# ═══════════════════════════════════════════════════════════════


_LOG_NAME_HINTS = ("auth", "secure", "syslog", "messages", "access", "error", "journal",
                   "kern", "daemon", "cron", "nginx", "apache", "httpd", "log")
_SKIP_SUFFIXES = (".zip", ".tar", ".png", ".jpg", ".pdf", ".db",
                  ".sqlite", ".pyc", ".so", ".bin", ".exe")

class IngestStats:
    """Mutable counters collected while streaming."""
    def __init__(self) -> None:
        self.files: List[str] = []
        self.lines = 0
        self.parsed = 0
        self.unparsed = 0
        self.bytes = 0
        self.errors: List[str] = []
        self.by_format: Counter = Counter()
        self.truncated = False
        self.loose = 0                  # lines of no known format
        self.no_time = 0                # left out by a time filter for want of a time
        self.year_assumed = 0
        self.started = time.time()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "files": self.files, "lines": self.lines, "parsed": self.parsed,
            "unparsed": self.unparsed, "bytes": self.bytes, "errors": self.errors, "loose": self.loose, "no_time": self.no_time,
            "year_assumed": self.year_assumed,
            "formats": dict(self.by_format), "truncated": self.truncated,
            "seconds": round(time.time() - self.started, 2),
        }

_OPENERS = ((b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ\x00", lzma.open))

def is_packed(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(6).startswith(tuple(mark for mark, _ in _OPENERS))
    except OSError:
        return False

def open_log(path: Path) -> io.TextIOBase:
    """Open a plain or packed log as a text stream — never loads the whole file.
    Raises ValueError for one that is no text."""
    with open(path, "rb") as f:
        head = f.read(6)
    opener = next((o for mark, o in _OPENERS if head.startswith(mark)), open)
    with opener(path, "rb") as f:
        start = f.read(4096)
    if start.startswith((b"\xff\xfe", b"\xfe\xff")):
        return io.TextIOWrapper(opener(path, "rb"), encoding="utf-16", errors="replace")
    if b"\0" in start:
        raise ValueError("no text file")
    return io.TextIOWrapper(opener(path, "rb"), encoding="utf-8-sig", errors="replace")

# a log holds what strangers sent: nothing of it may reach the terminal as a command
_CONTROL = {c: "?" for c in [*range(32), *range(127, 160)]}
_CONTROL[9] = " "

def iter_lines(path: Path, stats: Optional[IngestStats] = None) -> Iterator[Tuple[int, str]]:
    """Yield (lineno, line) pairs without control characters. What cannot be read is
    noted in stats, or raised if there are none."""
    maxlen = int(CONFIG.get("max_line_len", 16384))
    n = 0
    try:
        with open_log(path) as fh:
            for raw in fh:
                n += 1
                if stats is not None:
                    stats.bytes += len(raw)
                yield n, raw.rstrip("\r\n")[:maxlen].translate(_CONTROL)
    except (OSError, EOFError, zlib.error, lzma.LZMAError, ValueError) as e:
        if stats is None:
            raise
        stats.errors.append(f"{path}: " + (f"not readable after line {n}: " if n else "") + str(getattr(e, "strerror", None) or e))

def discover_files(directory: Path, recursive: bool = True) -> List[Path]:
    """Find log-looking files under a directory (rotated .1 / .gz included)."""
    out: List[Path] = []
    for root, dirs, names in os.walk(directory, onerror=lambda e: err(f"{e.filename}: {e.strerror}")):
        if not recursive:
            dirs.clear()
        for name in names:
            p, low = Path(root) / name, name.lower()
            if low.endswith(_SKIP_SUFFIXES) or not p.is_file():
                continue
            if any(h in low for h in _LOG_NAME_HINTS) or re.search(r"\.\d+(\.(gz|xz|bz2))?$", low) \
                    or low.endswith((".gz", ".xz", ".bz2", ".txt", ".jsonl", ".ndjson")):
                out.append(p)
    return sorted(out)

def sniff_format(path: Path) -> str:
    """Guess a log format from the first non-empty lines."""
    sample: List[str] = []
    for _, line in iter_lines(path, IngestStats()):       # what is wrong with it is told when it is read
        if line.strip():
            sample.append(line)
        if len(sample) >= 25:
            break
    if not sample:
        return "empty"
    votes: Counter = Counter()
    for ln in sample:
        s = ln.lstrip()
        if s.startswith("{") and s.rstrip().endswith("}"):
            votes["json"] += 1
        elif _ACCESS_RE.match(ln):
            votes["access"] += 1
        elif _NGINX_ERR_RE.match(ln) or _APACHE_ERR_RE.match(ln):
            votes["weberror"] += 1
        elif _SYSLOG_RE.match(ln) or _ISO_SYSLOG_RE.match(ln):
            votes["syslog"] += 1
        elif len(_KV_RE.findall(ln)) >= 3:
            votes["kv"] += 1
        else:
            votes["generic"] += 1
    return votes.most_common(1)[0][0]
