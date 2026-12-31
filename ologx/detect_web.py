from __future__ import annotations

import re
import urllib.parse
from collections import Counter
from typing import Any, Dict, List, Tuple

from .config import CONFIG
from .finding_model import finding, iso

# ═══════════════════════════════════════════════════════════════
# DETECTION ENGINE — WEB
# ═══════════════════════════════════════════════════════════════


_SCANNER_UA_RE = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|dirb\b|gobuster|feroxbuster|"
    r"ffuf|wfuzz|acunetix|nessus|openvas|qualys|netsparker|burp|arachni|w3af|skipfish|"
    r"hydra|medusa|whatweb|httpx|jaeles|zmeu|morfeus|masscan|censys|shodan|"
    r"python-requests|python-urllib|go-http-client|libwww-perl|curl/|wget/|java/|"
    r"\bhttpclient\b|okhttp|scrapy|paros|havij|commix|xsstrike|fimap", re.I)
_BENIGN_BOT_RE = re.compile(r"googlebot|bingbot|duckduckbot|yandexbot|baiduspider|applebot", re.I)

_SENSITIVE_PATHS = [
    r"/\.env\b", r"/\.git(/|$)", r"/\.svn", r"/\.hg", r"/\.ds_store", r"/\.htaccess", r"/\.htpasswd",
    r"/wp-login\.php", r"/wp-admin", r"/xmlrpc\.php", r"/wp-config", r"/wp-content/plugins",
    r"/phpmyadmin", r"/pma\b", r"/myadmin", r"/adminer", r"/admin(/|\.php|$)", r"/administrator",
    r"/manager/html", r"/console\b", r"/actuator", r"/server-status", r"/server-info",
    r"/cgi-bin/", r"/shell", r"/config\.(php|json|yml|yaml)", r"/backup", r"\.(bak|old|sql|swp)$",
    r"/etc/passwd", r"/boaform", r"/vendor/phpunit", r"/solr/", r"/jenkins", r"/druid",
    r"/telescope", r"/_ignition", r"/HNAP1", r"/owa/", r"/autodiscover", r"/ecp/",
    r"/\.aws/", r"/\.ssh/", r"/id_rsa", r"/debug", r"/api/v1/pods", r"/remote/fgt_lang",
]
_SENSITIVE_RE = re.compile("|".join(_SENSITIVE_PATHS), re.I)
_SECRET_RE = re.compile(r"/\.env\b|/\.git/(config|HEAD)|/wp-config\.php[.~_]|/id_rsa\b|/\.aws/|/\.ssh/|/\.htpasswd|/etc/passwd|\.sql$", re.I)
_TOOLS = ("python-requests", "python-urllib", "go-http-client", "libwww-perl", "curl", "wget", "java", "httpclient", "okhttp", "scrapy", "httpx")

_ATTACK_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("path traversal", re.compile(r"(\.\./|\.\.%2f|%2e%2e(/|%2f)|\.\.\\)", re.I)),
    ("SQL injection",  re.compile(r"(union(\s|%20|\+)+(all(\s|%20|\+)+)?select|'\s*or\s*'?1'?\s*=\s*'?1|"
                                  r"sleep\(\d|benchmark\(|information_schema|%27%20or%20|"
                                  r"select[\s+].+[\s+]from[\s+]|order(\s|%20|\+)by(\s|%20|\+)\d)", re.I)),
    ("XSS",            re.compile(r"(<script|%3cscript|javascript:|onerror=|onload=|alert\()", re.I)),
    ("command inj.",   re.compile(r"(;|%3b|\||%7c|`|\$\()\s*(id|cat|wget|curl|uname|whoami|bash|sh)(?=[\s+`;|&)%]|$)", re.I)),
    ("Log4Shell",      re.compile(r"\$\{(jndi|lower|upper|env|::-)", re.I)),
    ("LFI/RFI",        re.compile(r"(php://|file://|expect://|data://|=https?://[^&\s]+\.(?:txt|php|sh)\?*$)", re.I)),
    ("Shellshock",     re.compile(r"\(\)\s*\{\s*:;\s*\}")),
    ("SSTI",           re.compile(r"(\{\{.*\}\}|\$\{\d+\*\d+\}|%7b%7b)", re.I)),
]
_WEBSHELL_RE = re.compile(r"/(c99|r57|wso\d*|b374k|shell|cmd|webshell|alfa|alfanew|weevely|antsword)\.(php\d?|phtml|jspx?|aspx?)(\?|$)"
                          r"|\.(php\d?|phtml|jspx?|aspx?)\?(cmd|exec|command)=", re.I)

def detect_web(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    scan_thr = max(2, int(CONFIG.get("scan_threshold", 8)))
    err_ratio = float(CONFIG.get("http_err_ratio", 0.5))
    err_min = max(5, int(CONFIG.get("http_err_min", 20)))
    per_ip: Dict[str, Dict[str, Any]] = {}
    ua_hits: Dict[Tuple[str, str], Dict[str, Any]] = {}
    attacks: Dict[Tuple[str, str], Dict[str, Any]] = {}
    proxy_hits: Dict[str, Dict[str, Any]] = {}
    shells: Dict[Tuple[str, str], Dict[str, Any]] = {}
    served: Dict[Tuple[str, str], Dict[str, Any]] = {}
    minute_errs: Counter = Counter()
    minute_all: Counter = Counter()

    def bump(store: Dict, key: Any, ev: Dict[str, Any], sample: str = "") -> None:
        rec = store.get(key)
        ts = ev.get("ts")
        if rec is None:
            store[key] = {"count": 1, "first": ts, "last": ts, "sample": sample or ev.get("uri", ""),
                          "host": ev.get("host", ""), "statuses": Counter([ev.get("status", 0)])}
        else:
            rec["count"] += 1
            rec["statuses"][ev.get("status", 0)] += 1
            if ts and (rec["last"] is None or ts > rec["last"]):
                rec["last"] = ts
            if ts and (rec["first"] is None or ts < rec["first"]):
                rec["first"] = ts

    for ev in events:
        if ev.get("kind") != "http":
            continue
        ip = ev.get("ip") or "-"
        uri = ev.get("uri") or ""
        ua = ev.get("ua") or ""
        status = ev.get("status") or 0
        method = (ev.get("method") or "").upper()
        p = per_ip.get(ip)
        if p is None:
            p = per_ip[ip] = {"total": 0, "err": 0, "probes": Counter(), "first": ev.get("ts"),
                              "last": ev.get("ts"), "host": ev.get("host", "")}
        p["total"] += 1
        if status >= 400:
            p["err"] += 1
        if ev.get("ts"):
            p["last"] = ev["ts"]
            mk = ev["ts"].replace(second=0, microsecond=0)
            minute_all[mk] += 1
            if status >= 400:
                minute_errs[mk] += 1
        path = uri.split("?")[0]
        # who gets /admin has it; who looks for it gets an error
        if _SENSITIVE_RE.search(path) and (status >= 400 or status == 0 or _SECRET_RE.search(path)):
            p["probes"][path] += 1
        if status in (200, 206) and _SECRET_RE.search(path) and (ev.get("size") or 0) > 0:
            bump(served, (ip, path), ev, uri)
        if ua and _SCANNER_UA_RE.search(ua) and not _BENIGN_BOT_RE.search(ua):
            tool = _SCANNER_UA_RE.search(ua).group(0).lower().rstrip("/")
            bump(ua_hits, (ip, tool), ev, ua)
        try:
            dec = urllib.parse.unquote_plus(uri)
        except (TypeError, ValueError):
            dec = uri
        for label, rx in _ATTACK_PATTERNS:
            if rx.search(uri) or rx.search(dec) or (label == "Log4Shell" and rx.search(ua)) \
                    or (label == "Shellshock" and rx.search(ua)):
                bump(attacks, (ip, label), ev, uri)
                break
        if method == "CONNECT" or uri.lower().startswith(("http://", "https://")) \
                or re.match(r"^[\w.-]+:\d+$", uri):
            bump(proxy_hits, ip, ev, f"{method} {uri}")
        if _WEBSHELL_RE.search(uri) and status in (200, 201):
            bump(shells, (ip, uri.split("?")[0]), ev, uri)
        if ev.get("bad_request"):
            bump(attacks, (ip, "malformed request"), ev, ev.get("msg", ""))

    for (ip, tool), r in ua_hits.items():
        sev = "high" if tool in ("sqlmap", "nikto", "nuclei", "wpscan", "acunetix", "havij", "commix",
                                  "hydra", "nessus", "openvas", "netsparker", "masscan", "zgrab") else "low"
        out.append(finding(
            "web_scanner_ua", sev, f"{'Client program' if tool in _TOOLS else 'Scanner'} '{tool}' from {ip} ({r['count']} requests)",
            f"User-Agent: {r['sample']}", ip=ip, host=r["host"], count=r["count"],
            first=r["first"], last=r["last"], fix=f"Block {ip} at the WAF / firewall."))
    for ip, p in per_ip.items():
        probes = p["probes"]
        n = sum(probes.values())
        if n >= scan_thr:
            sev = "high" if n >= scan_thr * 4 else "medium"
            out.append(finding(
                "web_path_probe", sev, f"Path scan: {ip} probed {n} sensitive paths ({len(probes)} unique)",
                "Top: " + ", ".join(f"{u}×{c}" for u, c in probes.most_common(8)),
                ip=ip, host=p["host"], count=n, first=p["first"], last=p["last"],
                fix="Block the scanner; ensure .env/.git/admin are not web-reachable."))
        elif n and any(_SECRET_RE.search(u) for u in probes):
            out.append(finding(
                "web_path_probe", "low", f"{ip} asked for files that hold secrets",
                ", ".join(list(probes)[:6]), ip=ip, host=p["host"], count=n, first=p["first"],
                last=p["last"], fix="What was answered with 200 is listed separately."))
        if p["total"] >= err_min and p["err"] / max(1, p["total"]) >= err_ratio:
            out.append(finding(
                "web_error_spike", "medium" if p["err"] < 200 else "high",
                f"Error spike from {ip}: {p['err']}/{p['total']} responses were 4xx/5xx",
                f"Error ratio {p['err'] / p['total']:.0%} (threshold {err_ratio:.0%}). "
                "Typical of content discovery / fuzzing.",
                ip=ip, host=p["host"], count=p["err"], first=p["first"], last=p["last"],
                fix="Rate-limit or block; review WAF rules."))
    for (ip, label), r in attacks.items():
        succ = sum(c for s, c in r["statuses"].items() if 200 <= s < 300)
        # an attempt that was turned down is one step less than one that got an answer
        steps = ["medium", "high", "critical"]
        level = (label in ("Log4Shell", "Shellshock", "command inj.", "SQL injection", "path traversal", "LFI/RFI", "SSTI")) + bool(succ)
        sev = steps[level] if label != "malformed request" else "low"
        detail = f"Sample: {r['sample']}" + (f"  — {succ} answered with 2xx, check what was sent back" if succ else "")
        out.append(finding(
            "web_attack", sev, f"{label} attempts from {ip} ({r['count']}×)", detail,
            ip=ip, host=r["host"], count=r["count"], first=r["first"], last=r["last"],
            fix="Patch the target app, enable WAF rules, block the source."))
    for ip, r in proxy_hits.items():
        succ = sum(c for s, c in r["statuses"].items() if 200 <= s < 300)
        out.append(finding(
            "web_proxy_abuse", "high" if succ else "low",
            f"Proxy-style requests from {ip} ({r['count']}×, {succ} succeeded)",
            f"Sample: {r['sample']} — absolute-URI / CONNECT requests probe for an open proxy.",
            ip=ip, host=r["host"], count=r["count"], first=r["first"], last=r["last"],
            fix="Ensure the server is not an open forward proxy (disable proxy modules)."))
    for (ip, path), r in served.items():
        out.append(finding(
            "web_path_probe", "critical", f"{path} was handed out to {ip}", f"{r['count']} answer(s) with status 200.",
            ip=ip, host=r["host"], count=r["count"], first=r["first"], last=r["last"],
            fix="Take the file off the web server and replace every secret in it."))
    for (ip, path), r in shells.items():
        out.append(finding(
            "web_shell", "critical", f"Possible web shell {path} accessed by {ip}",
            f"Sample: {r['sample']}", ip=ip, host=r["host"], count=r["count"],
            first=r["first"], last=r["last"],
            fix="Take the file offline, diff the webroot against a known-good copy, rotate secrets."))
    # global per-minute error spikes
    if minute_errs:
        vals = list(minute_all.values())
        avg = sum(vals) / max(1, len(vals))
        for mk, n in sorted(minute_errs.items(), key=lambda kv: -kv[1])[:3]:
            if n >= max(err_min, avg * 5):
                out.append(finding(
                    "web_error_spike", "medium", f"Site-wide 4xx/5xx spike at {iso(mk)[:16]}: {n} errors/min",
                    f"Average request rate {avg:.1f}/min.", count=n, first=mk, last=mk))
    return out
