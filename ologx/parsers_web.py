from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .event_model import new_event
from .time_parsing import parse_clf_ts, parse_iso_ts

# ═══════════════════════════════════════════════════════════════
# PARSERS — WEB (combined / common access, Apache / Nginx error)
# ═══════════════════════════════════════════════════════════════


_ACCESS_RE = re.compile(
    r'^(?:(?P<vhost>[^\s:]+(?::\d+)?)\s+)?(?P<ip>[0-9a-fA-F:.]+|-)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+'
    r'\[(?P<ts>[^\]]+)\]\s+"(?P<req>(?:[^"\\]|\\.)*)"\s+(?P<status>\d{3}|-)\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<ref>(?:[^"\\]|\\.)*)"\s+"(?P<ua>(?:[^"\\]|\\.)*)")?')
_REQ_RE = re.compile(r"^(?P<method>[A-Z]{3,10})\s+(?P<uri>\S+)(?:\s+(?P<proto>HTTP/[\d.]+))?$")

_NGINX_ERR_RE = re.compile(
    r"^(?P<ts>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>\w+)\] \d+#\d+: (?:\*\d+ )?(?P<msg>.*)$")
_APACHE_ERR_RE = re.compile(
    r"^\[(?P<ts>[A-Z][a-z]{2} [A-Z][a-z]{2} \d\d \d\d:\d\d:\d\d(?:\.\d+)? \d{4})\] "
    r"\[(?:(?P<mod>[\w-]+):)?(?P<level>\w+)\](?: \[pid \d+(?::tid \d+)?\])?"
    r"(?: \[client (?P<ip>[0-9a-fA-F:.]+)(?::\d+)?\])? (?P<msg>.*)$")
_ERR_CLIENT_RE = re.compile(r"client: (?P<ip>[0-9a-fA-F:.]+)")
_ERR_REQ_RE = re.compile(r'request: "(?P<req>[^"]*)"')

def parse_access_line(line: str) -> Optional[Dict[str, Any]]:
    m = _ACCESS_RE.match(line)
    if not m:
        return None
    req = m.group("req") or ""
    rm = _REQ_RE.match(req)
    method, uri = (rm.group("method"), rm.group("uri")) if rm else ("", req)
    status = m.group("status")
    size = m.group("size")
    ev = new_event(
        ts=parse_clf_ts(m.group("ts")), host=m.group("vhost") or "", service="web",
        kind="http", action="request", ip="" if m.group("ip") == "-" else m.group("ip"),
        user="" if m.group("user") == "-" else m.group("user"),
        method=method, uri=uri, status=int(status) if status.isdigit() else 0,
        size=int(size) if size.isdigit() else 0,
        ua=(m.group("ua") or "") if m.group("ua") != "-" else "",
        referer=(m.group("ref") or "") if m.group("ref") != "-" else "",
        msg=req, fmt="access")
    ev["bad_request"] = rm is None and bool(req) and req != "-"
    return ev

def parse_weberror_line(line: str) -> Optional[Dict[str, Any]]:
    m = _NGINX_ERR_RE.match(line)
    if m:
        ts = parse_iso_ts(m.group("ts").replace("/", "-"))
        msg = m.group("msg")
        ipm = _ERR_CLIENT_RE.search(msg)
        ev = new_event(ts=ts, service="web", kind="http_error", action=m.group("level"),
                       ip=ipm.group("ip") if ipm else "", msg=msg, fmt="weberror")
        rq = _ERR_REQ_RE.search(msg)
        if rq:
            rm = _REQ_RE.match(rq.group("req"))
            if rm:
                ev["method"], ev["uri"] = rm.group("method"), rm.group("uri")
        return ev
    m = _APACHE_ERR_RE.match(line)
    if m:
        ts = parse_iso_ts(m.group("ts"))
        return new_event(ts=ts, service="web", kind="http_error", action=m.group("level"),
                         ip=m.group("ip") or "", msg=m.group("msg"), fmt="weberror")
    return None
