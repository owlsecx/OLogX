from __future__ import annotations

import gzip
import io
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .config import CONFIG
from .parsers_structured import _KV_RE
from .parsers_syslog import _ISO_SYSLOG_RE, _SYSLOG_RE
from .parsers_web import _ACCESS_RE, _APACHE_ERR_RE, _NGINX_ERR_RE

# ═══════════════════════════════════════════════════════════════
# INGEST — STREAMING READERS (plain + gzip)
# ═══════════════════════════════════════════════════════════════


_LOG_NAME_HINTS = ("auth", "secure", "syslog", "messages", "access", "error", "journal",
                   "kern", "daemon", "cron", "nginx", "apache", "httpd", "log")
_SKIP_SUFFIXES = (".zip", ".xz", ".bz2", ".zst", ".tar", ".png", ".jpg", ".pdf", ".db",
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
        self.started = time.time()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "files": self.files, "lines": self.lines, "parsed": self.parsed,
            "unparsed": self.unparsed, "bytes": self.bytes, "errors": self.errors[:50],
            "formats": dict(self.by_format), "truncated": self.truncated,
            "seconds": round(time.time() - self.started, 2),
        }

def is_gzip(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"\x1f\x8b"
    except OSError:
        return False

def open_log(path: Path) -> io.TextIOBase:
    """Open plain or gzip log as a text stream — never loads the whole file."""
    if is_gzip(path):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")

def iter_lines(path: Path, stats: Optional[IngestStats] = None) -> Iterator[Tuple[int, str]]:
    """Yield (lineno, line) pairs, stripping newline; tolerant to I/O errors."""
    maxlen = int(CONFIG.get("max_line_len", 16384))
    try:
        fh = open_log(path)
    except OSError as e:
        if stats is not None:
            stats.errors.append(f"{path}: {e}")
        return
    n = 0
    try:
        with fh:
            for raw in fh:
                n += 1
                if stats is not None:
                    stats.bytes += len(raw)
                line = raw.rstrip("\r\n")
                if len(line) > maxlen:
                    line = line[:maxlen]
                yield n, line
    except (OSError, EOFError, gzip.BadGzipFile if hasattr(gzip, "BadGzipFile") else OSError) as e:
        if stats is not None:
            stats.errors.append(f"{path}: read error at line {n}: {e}")
    except UnicodeError as e:
        if stats is not None:
            stats.errors.append(f"{path}: decode error at line {n}: {e}")

def discover_files(directory: Path, recursive: bool = True) -> List[Path]:
    """Find log-looking files under a directory (rotated .1 / .gz included)."""
    out: List[Path] = []
    try:
        it = directory.rglob("*") if recursive else directory.glob("*")
        for p in it:
            try:
                if not p.is_file():
                    continue
            except OSError:
                continue
            name = p.name.lower()
            if name.endswith(_SKIP_SUFFIXES):
                continue
            if any(h in name for h in _LOG_NAME_HINTS) or re.search(r"\.\d+(\.gz)?$", name) \
                    or name.endswith((".gz", ".txt", ".jsonl", ".ndjson")):
                out.append(p)
    except OSError:
        pass
    return sorted(out)

def sniff_format(path: Path) -> str:
    """Guess a log format from the first non-empty lines."""
    sample: List[str] = []
    for _, line in iter_lines(path):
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
