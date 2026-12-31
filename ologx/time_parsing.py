from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Optional

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# TIME PARSING
# ═══════════════════════════════════════════════════════════════


_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}

def _year() -> int:
    y = CONFIG.get("default_year", 0)
    return y if isinstance(y, int) and 1970 <= y <= 2100 else datetime.now().year

def _naive(dt: datetime) -> datetime:
    """Convert aware datetimes to local naive time for uniform sorting."""
    if dt.tzinfo is not None:
        try:
            return dt.astimezone().replace(tzinfo=None)
        except (ValueError, OverflowError, OSError):
            return dt.replace(tzinfo=None)
    return dt

def parse_syslog_ts(mon: str, day: str, hms: str) -> Optional[datetime]:
    try:
        m = _MONTHS.get(mon.lower()[:3])
        if not m:
            return None
        hh, mm, ss = (int(x) for x in hms.split(":")[:3])
        year = _year()
        if m == 2 and int(day) == 29:           # only a leap year can be meant
            while year % 4 or year % 100 == 0 and year % 400:
                year -= 1
        dt = datetime(year, m, int(day), hh, mm, ss)
        # Syslog lines from December read in January belong to last year.
        if dt > datetime.now() + timedelta(days=2):
            dt = dt.replace(year=dt.year - (4 if m == 2 and int(day) == 29 else 1))
        return dt
    except (ValueError, TypeError):
        return None

def parse_iso_ts(s: str) -> Optional[datetime]:
    s = s.strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        # trim sub-microsecond precision (journald / RFC5424 sometimes 9 digits)
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)
        return _naive(datetime.fromisoformat(s.replace(" ", "T", 1) if "T" not in s and re.match(r"\d{4}-\d\d-\d\d \d", s) else s))
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S",
                "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S",
                "%a %b %d %H:%M:%S.%f %Y", "%a %b %d %H:%M:%S %Y"):
        try:
            return _naive(datetime.strptime(s, fmt))
        except ValueError:
            continue
    if re.fullmatch(r"\d{10}(\.\d+)?", s):
        try:
            return datetime.fromtimestamp(float(s))
        except (ValueError, OverflowError, OSError):
            return None
    if re.fullmatch(r"\d{13}", s):
        try:
            return datetime.fromtimestamp(int(s) / 1000.0)
        except (ValueError, OverflowError, OSError):
            return None
    return None

def parse_clf_ts(s: str) -> Optional[datetime]:
    """Common Log Format: 10/Oct/2026:13:55:36 +0300"""
    try:
        return _naive(datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z"))
    except ValueError:
        try:
            return datetime.strptime(s.split()[0], "%d/%b/%Y:%H:%M:%S")
        except (ValueError, IndexError):
            return None

_REL_RE = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.I)

def parse_since(s: str) -> Optional[datetime]:
    """Accept '30m', '24h', '7d', '2w', 'today', 'yesterday' or an absolute time."""
    if not s:
        return None
    s = s.strip()
    low = s.lower()
    now = datetime.now()
    if low == "today":
        return now.replace(hour=0, minute=0, second=0, microsecond=0)
    if low == "yesterday":
        return (now - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    m = _REL_RE.match(s)
    if m:
        n, unit = int(m.group(1)), m.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        return now - timedelta(seconds=n * mult)
    dt = parse_iso_ts(s)
    if dt:
        return dt
    try:
        return datetime.strptime(s, "%Y-%m-%d")
    except ValueError:
        return None
