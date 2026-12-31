from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

from .event_model import new_event
from .ip_helpers import _IPV4_RE, norm_ip, valid_ip
from .parsers_syslog import parse_auth_message, parse_syslog_line
from .parsers_web import _REQ_RE, parse_access_line, parse_weberror_line
from .time_parsing import parse_clf_ts, parse_iso_ts, parse_syslog_ts

# ═══════════════════════════════════════════════════════════════
# PARSERS — STRUCTURED (JSON lines, key=value)
# ═══════════════════════════════════════════════════════════════


_KV_RE = re.compile(r'(?P<k>[A-Za-z_][\w.\-]*)=(?P<v>"(?:[^"\\]|\\.)*"|\'[^\']*\'|\S+)')

_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "ts":      ("ts", "time", "timestamp", "@timestamp", "date", "datetime", "eventtime",
                "__realtime_timestamp", "_source_realtime_timestamp", "t"),
    "host":    ("host", "hostname", "_hostname", "server", "computer", "vhost"),
    "service": ("service", "program", "app", "syslog_identifier", "_comm", "process", "unit",
                "_systemd_unit", "logger"),
    "user":    ("user", "username", "usr", "uid_name", "account", "login", "remote_user", "suser"),
    "ip":      ("ip", "src", "src_ip", "srcip", "client", "client_ip", "remote_addr", "rhost",
                "source_ip", "clientip", "remote_ip", "addr", "x_forwarded_for"),
    "method":  ("method", "http_method", "request_method", "verb"),
    "uri":     ("uri", "url", "path", "request_uri", "request", "uri_path"),
    "status":  ("status", "status_code", "http_status", "code", "response"),
    "ua":      ("ua", "user_agent", "http_user_agent", "useragent", "agent"),
    "msg":     ("msg", "message", "event", "log", "text", "description"),
    "action":  ("action", "outcome", "result", "event_type", "type"),
}

def _map_fields(d: Dict[str, Any]) -> Dict[str, Any]:
    low = {str(k).lower(): v for k, v in d.items()}
    ev = new_event(kind="structured", action="record")
    for key, aliases in _FIELD_ALIASES.items():
        for a in aliases:
            if a in low and low[a] not in (None, "", "-"):
                v = low[a]
                if key == "ts":
                    if isinstance(v, (int, float)):
                        s = str(v)
                        if len(s.split(".")[0]) == 16:   # journald microseconds
                            v = float(v) / 1e6
                        elif len(s.split(".")[0]) == 13:
                            v = float(v) / 1e3
                        try:
                            ev["ts"] = datetime.fromtimestamp(float(v))
                        except (ValueError, OverflowError, OSError):
                            pass
                    else:
                        s = str(v)
                        if re.fullmatch(r"\d{16}", s):
                            try:
                                ev["ts"] = datetime.fromtimestamp(int(s) / 1e6)
                            except (ValueError, OverflowError, OSError):
                                pass
                        else:
                            ev["ts"] = parse_iso_ts(s) or parse_clf_ts(s)
                elif key == "status":
                    try:
                        ev["status"] = int(str(v)[:3])
                    except ValueError:
                        pass
                else:
                    ev[key] = str(v)[:2000]
                break
    if ev["uri"] and " " in ev["uri"]:
        rm = _REQ_RE.match(ev["uri"])
        if rm:
            ev["method"], ev["uri"] = rm.group("method"), rm.group("uri")
    if ev["uri"] or ev["status"]:
        ev["kind"], ev["service"] = "http", ev["service"] or "web"
        ev["action"] = "request"
    if ev["ip"] and not valid_ip(ev["ip"]):
        ipm = _IPV4_RE.search(ev["ip"])
        ev["ip"] = ipm.group(0) if ipm else ev["ip"]
    # A journald JSON export: re-parse the MESSAGE through the auth classifier
    if ev["msg"] and ev["service"] and ev["kind"] == "structured":
        ts, host = ev["ts"], ev["host"]
        ev["pid"] = str(low.get("_pid") or low.get("syslog_pid") or low.get("pid") or "")
        parse_auth_message(ev, ev["service"], ev["msg"])
        ev["ts"], ev["host"] = ts, host
    return ev

def parse_json_line(line: str) -> Optional[Dict[str, Any]]:
    s = line.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    try:
        d = json.loads(s)
    except (ValueError, RecursionError):
        return None
    if not isinstance(d, dict):
        return None
    ev = _map_fields(d)
    ev["fmt"] = "json"
    return ev

def parse_kv_line(line: str) -> Optional[Dict[str, Any]]:
    pairs = _KV_RE.findall(line)
    if len(pairs) < 2:
        return None
    d: Dict[str, Any] = {}
    for k, v in pairs:
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        d[k] = v
    ev = _map_fields(d)
    if ev["ts"] is None:
        lead = re.match(r"^(\S+(?:[T ]\S+)?)\s", line)
        if lead:
            ev["ts"] = parse_iso_ts(lead.group(1))
    ev["fmt"] = "kv"
    return ev

def parse_generic_line(line: str) -> Optional[Dict[str, Any]]:
    """Last resort: leading timestamp + any IP + full message."""
    s = line.strip()
    if not s:
        return None
    ts = None
    m = re.match(r"^\[?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\]?\s*(.*)$", s)
    if m:
        ts, s = parse_iso_ts(m.group(1)), m.group(2)
    else:
        m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+(.*)$", s)
        if m:
            ts, s = parse_syslog_ts(m.group(1), m.group(2), m.group(3)), m.group(4)
    ev = new_event(ts=ts, kind="generic", action="line", msg=s[:2000], fmt="generic")
    ipm = _IPV4_RE.search(s)
    if ipm:
        ev["ip"] = ipm.group(0)
    low = s.lower()
    if "fail" in low and ("auth" in low or "login" in low or "password" in low):
        ev["kind"], ev["action"] = "auth", "generic_auth_fail"
        um = re.search(r"user[= :]+'?([\w.@-]+)", s, re.I)
        if um:
            ev["user"] = um.group(1)
    return ev

_PARSER_CHAIN = {
    "syslog":   (parse_syslog_line, parse_generic_line),
    "access":   (parse_access_line, parse_generic_line),
    "weberror": (parse_weberror_line, parse_generic_line),
    "json":     (parse_json_line, parse_kv_line, parse_generic_line),
    "kv":       (parse_kv_line, parse_generic_line),
    "generic":  (parse_syslog_line, parse_access_line, parse_json_line, parse_kv_line,
                 parse_generic_line),
}

def parse_line(line: str, fmt: str = "generic") -> Optional[Dict[str, Any]]:
    """Parse one line with the preferred chain, then with all others; never raises."""
    first = _PARSER_CHAIN.get(fmt, ())[:-1]
    for fn in first + tuple(x for x in (parse_weberror_line,) + _PARSER_CHAIN["generic"] if x not in first):
        try:
            ev = fn(line)
        except Exception:     # a single malformed line must never kill a run
            ev = None
        if ev is not None:
            if ev.get("ip"):
                ev["ip"] = norm_ip(ev["ip"])
            return ev
    return None
