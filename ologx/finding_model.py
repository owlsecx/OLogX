from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

DETECTIONS: Dict[str, Tuple[str, str]] = {
    "ssh_bruteforce":   ("SSH brute-force burst",         "T1110.001"),
    "ssh_spray":        ("Password spray across users",   "T1110.003"),
    "ssh_success_after":("Login success after failures",  "T1110"),
    "ssh_root_login":   ("Direct root SSH login",         "T1078.003"),
    "ssh_invalid_users":("Invalid-user enumeration",      "T1087"),
    "account_created":  ("New local account",             "T1136.001"),
    "priv_group":       ("Privileged group change",       "T1098"),
    "sudo_failure":     ("sudo authentication failures",  "T1548.003"),
    "sudo_shell":       ("sudo to interactive shell",     "T1548.003"),
    "su_root":          ("su to root",                    "T1548"),
    "cron_suspicious":  ("Suspicious cron command",       "T1053.003"),
    "web_scanner_ua":   ("Scanner / tool User-Agent",     "T1595.002"),
    "web_path_probe":   ("Sensitive path probing",        "T1595.003"),
    "web_attack":       ("Injection / traversal payload", "T1190"),
    "web_error_spike":  ("4xx/5xx error spike",           "T1595"),
    "web_proxy_abuse":  ("Open-proxy / CONNECT attempt",  "T1090"),
    "web_shell":        ("Possible web shell access",     "T1505.003"),
    "off_hours":        ("Off-hours privileged activity", "T1078"),
    "time_anomaly":     ("Timestamp anomaly",             "T1070.006"),
    "ioc_match":        ("IOC match",                     "IOC"),
    "baseline_spike":   ("Baseline spike",                "BASE"),
}

def finding(det: str, severity: str, title: str, detail: str = "",
            ip: str = "", user: str = "", host: str = "", count: int = 0,
            first: Optional[datetime] = None, last: Optional[datetime] = None,
            evidence: str = "", fix: str = "") -> Dict[str, Any]:
    if severity not in _SEV_RANK:
        severity = "info"
    name, technique = DETECTIONS.get(det, (det, ""))
    return {
        "detection": det, "name": name, "technique": technique,
        "severity": severity, "title": title, "detail": detail,
        "ip": ip, "user": user, "host": host, "count": int(count),
        "first": iso(first), "last": iso(last),
        "evidence": evidence[:300], "fix": fix,
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def iso(dt: Optional[datetime]) -> str:
    if dt is None:
        return ""
    try:
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, AttributeError):
        return ""

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
