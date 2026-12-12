from __future__ import annotations

import grp
import re
from collections import Counter, defaultdict, deque
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .finding_model import finding
from .ip_helpers import geo_class
from .parsers_syslog import _PRIV_GROUPS

# ═══════════════════════════════════════════════════════════════
# DETECTION ENGINE — AUTH / PRIVILEGE
# ═══════════════════════════════════════════════════════════════


_FAIL_ACTIONS = {"ssh_failed", "ssh_invalid_user", "ssh_maxauth", "pam_failure", "generic_auth_fail"}

def _sliding_bursts(times: List[datetime], threshold: int, window: int) -> List[Tuple[datetime, datetime, int]]:
    """Return non-overlapping bursts where >= threshold events fall within `window` seconds."""
    bursts: List[Tuple[datetime, datetime, int]] = []
    if len(times) < threshold:
        return bursts
    times = sorted(times)
    dq: Deque[datetime] = deque()
    start: Optional[datetime] = None
    count = 0
    last: Optional[datetime] = None
    for t in times:
        dq.append(t)
        while dq and (t - dq[0]).total_seconds() > window:
            dq.popleft()
        if len(dq) >= threshold:
            if start is None:
                start, count = dq[0], len(dq)
            else:
                count += 1
            last = t
        elif start is not None and last is not None and (t - last).total_seconds() > window:
            bursts.append((start, last, count))
            start, count, last = None, 0, None
    if start is not None and last is not None:
        bursts.append((start, last, count))
    return bursts

def _repeat(ev: Dict[str, Any]) -> int:
    try:
        return max(1, int(ev.get("repeat", 1)))
    except (TypeError, ValueError):
        return 1

def detect_auth(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    thr = max(2, int(CONFIG.get("bf_threshold", 5)))
    win = max(10, int(CONFIG.get("bf_window", 300)))
    spray_n = max(2, int(CONFIG.get("spray_users", 4)))
    spray_w = max(30, int(CONFIG.get("spray_window", 900)))

    fails_by_ip: Dict[str, List[datetime]] = defaultdict(list)
    users_by_ip: Dict[str, List[Tuple[datetime, str]]] = defaultdict(list)
    invalid_by_ip: Dict[str, Set[str]] = defaultdict(set)
    fails_by_user: Counter = Counter()
    host_of_ip: Dict[str, str] = {}
    last_fail: Dict[Tuple[str, str], Tuple[datetime, int]] = {}
    fail_count_ip: Counter = Counter()

    for ev in events:
        act = ev.get("action")
        ts = ev.get("ts")
        ip = ev.get("ip") or ""
        user = ev.get("user") or ""
        if act in _FAIL_ACTIONS and ip:
            n = _repeat(ev)
            if ts:
                fails_by_ip[ip].extend([ts] * n)
                if user:
                    users_by_ip[ip].append((ts, user))
            fail_count_ip[ip] += n
            host_of_ip.setdefault(ip, ev.get("host", ""))
            if user:
                fails_by_user[user] += n
            if act == "ssh_invalid_user" or ev.get("invalid"):
                invalid_by_ip[ip].add(user)
            prev = last_fail.get((ip, user))
            last_fail[(ip, user)] = (ts or datetime.min, (prev[1] if prev else 0) + n)
            last_fail[(ip, "*")] = (ts or datetime.min, last_fail.get((ip, "*"), (None, 0))[1] + n)
        elif act == "ssh_accepted":
            pf = last_fail.get((ip, user)) or last_fail.get((ip, "*"))
            if pf and pf[1] >= max(3, thr // 2):
                sev = "critical" if pf[1] >= thr else "high"
                out.append(finding(
                    "ssh_success_after", sev,
                    f"{user}@{ev.get('host') or '?'} logged in from {ip} after {pf[1]} failures",
                    "A successful authentication immediately following repeated failures from the "
                    "same source is a strong indicator of a guessed credential.",
                    ip=ip, user=user, host=ev.get("host", ""), count=pf[1], first=pf[0], last=ts,
                    evidence=ev.get("raw", ev.get("msg", "")),
                    fix=f"Rotate {user}'s credentials, review the session, block {ip}, enforce keys-only auth."))
                last_fail.pop((ip, user), None)
                last_fail.pop((ip, "*"), None)
            if user == "root":
                out.append(finding(
                    "ssh_root_login", "high", f"Direct root SSH login from {ip}",
                    "Root logged in directly over SSH; this bypasses per-user accountability.",
                    ip=ip, user="root", host=ev.get("host", ""), count=1, first=ts, last=ts,
                    evidence=ev.get("raw", ""), fix="Set 'PermitRootLogin no' (or prohibit-password)."))
            if ev.get("method") == "password" and geo_class(ip) == "public":
                out.append(finding(
                    "ssh_success_after", "low", f"Password SSH login for {user} from public IP {ip}",
                    "Password authentication from the internet is exposed to credential stuffing.",
                    ip=ip, user=user, host=ev.get("host", ""), count=1, first=ts, last=ts,
                    evidence=ev.get("raw", ""), fix="Use public-key auth; set PasswordAuthentication no."))

    for ip, times in fails_by_ip.items():
        for start, end, cnt in _sliding_bursts(times, thr, win):
            sev = "critical" if cnt >= thr * 10 else "high" if cnt >= thr * 3 else "medium"
            out.append(finding(
                "ssh_bruteforce", sev,
                f"Brute-force: {cnt} failed logins from {ip} in {int((end - start).total_seconds())}s",
                f"Threshold {thr} failures / {win}s exceeded. Geo class: {geo_class(ip)}.",
                ip=ip, host=host_of_ip.get(ip, ""), count=cnt, first=start, last=end,
                fix=f"Block {ip} (fail2ban / nftables), disable password auth, rate-limit SSH."))
    for ip, pairs in users_by_ip.items():
        pairs.sort()
        dq: Deque[Tuple[datetime, str]] = deque()
        reported = False
        for t, u in pairs:
            dq.append((t, u))
            while dq and (t - dq[0][0]).total_seconds() > spray_w:
                dq.popleft()
            distinct = {x[1] for x in dq}
            if len(distinct) >= spray_n and not reported:
                allu = sorted({x[1] for x in pairs})
                out.append(finding(
                    "ssh_spray", "high",
                    f"Password spray: {ip} tried {len(allu)} distinct users",
                    "Many usernames from one source within a short window: " + ", ".join(allu[:15])
                    + (" …" if len(allu) > 15 else ""),
                    ip=ip, host=host_of_ip.get(ip, ""), count=len(allu), first=dq[0][0], last=t,
                    fix="Block the source, audit those accounts for weak passwords."))
                reported = True
    for ip, users in invalid_by_ip.items():
        if len(users) >= 3:
            out.append(finding(
                "ssh_invalid_users", "medium", f"User enumeration: {len(users)} invalid users from {ip}",
                "Probing for non-existent accounts: " + ", ".join(sorted(users)[:12]),
                ip=ip, host=host_of_ip.get(ip, ""), count=len(users),
                fix="Block the source; consider AllowUsers / AllowGroups in sshd_config."))
    for user, n in fails_by_user.most_common(5):
        if n >= thr * 4 and user not in ("", "root"):
            out.append(finding(
                "ssh_bruteforce", "medium", f"Account under attack: {user} ({n} failures)",
                "One account is being targeted from one or more sources.", user=user, count=n,
                fix=f"Verify {user} uses strong auth / MFA; consider lockout policy."))
        elif user == "root" and n >= thr:
            out.append(finding(
                "ssh_bruteforce", "medium", f"root targeted with {n} failed logins",
                "Root brute-forcing is constant on exposed hosts; ensure root SSH is disabled.",
                user="root", count=n, fix="PermitRootLogin no"))
    return out

_SUSPICIOUS_CMD_RE = re.compile(
    r"(curl|wget)\s[^|;]*\|\s*(ba|z|da)?sh|base64\s+-d|/dev/tcp/|nc\s+-[a-z]*e\s|ncat\s|socat\s|"
    r"python[23]?\s+-c|perl\s+-e|chmod\s+[0-7]*[67][0-7]*\s+/tmp|/tmp/\.[^\s/]+|/dev/shm/|"
    r"mkfifo|xmrig|minerd|cryptonight|stratum\+tcp", re.I)
_SHELL_CMD_RE = re.compile(r"(^|/)(ba|z|da|fi|k|tc)?sh(\s|$)|\bsu\s*(-|$)|-i\s*$|\bvisudo\b|"
                           r"/etc/(sudoers|shadow|passwd)\b", re.I)

def detect_priv(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    sudo_fail: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    seen_shell: Set[Tuple[str, str]] = set()
    seen_cron: Set[str] = set()
    whs = int(CONFIG.get("work_hours_start", 7))
    whe = int(CONFIG.get("work_hours_end", 20))
    off_hours: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        act = ev.get("action")
        ts = ev.get("ts")
        user = ev.get("user", "")
        if act == "sudo_fail":
            sudo_fail[user].append(ev)
        elif act == "sudo_cmd":
            cmd = ev.get("cmd", "")
            if _SHELL_CMD_RE.search(cmd) and (user, cmd) not in seen_shell:
                seen_shell.add((user, cmd))
                out.append(finding(
                    "sudo_shell", "medium", f"{user} ran privileged shell/sensitive file via sudo",
                    f"COMMAND={cmd[:160]}", user=user, host=ev.get("host", ""), count=1,
                    first=ts, last=ts, evidence=ev.get("raw", ""),
                    fix="Confirm this was authorized; restrict sudoers to specific commands."))
            if _SUSPICIOUS_CMD_RE.search(cmd):
                out.append(finding(
                    "sudo_shell", "critical", f"Suspicious command executed as root by {user}",
                    f"COMMAND={cmd[:200]}", user=user, host=ev.get("host", ""), count=1,
                    first=ts, last=ts, evidence=ev.get("raw", ""),
                    fix="Isolate host, capture memory/disk, investigate the dropped payload."))
        elif act == "su_ok" and ev.get("target", "root") == "root":
            out.append(finding(
                "su_root", "low", f"{user or '?'} switched to root with su",
                "Interactive su to root.", user=user, host=ev.get("host", ""), count=1,
                first=ts, last=ts, evidence=ev.get("raw", "")))
        elif act == "su_fail":
            out.append(finding(
                "su_root", "medium", f"Failed su to {ev.get('target') or 'root'} by {user or '?'}",
                "Failed su attempt.", user=user, host=ev.get("host", ""), count=1,
                first=ts, last=ts, evidence=ev.get("raw", "")))
        elif act == "user_add":
            sev = "high" if str(ev.get("uid", "")) == "0" else "medium"
            out.append(finding(
                "account_created", "critical" if sev == "high" else sev,
                f"New user created: {user} (UID={ev.get('uid', '?')})",
                "UID 0 duplicates root!" if sev == "high" else "Verify this account was expected.",
                user=user, host=ev.get("host", ""), count=1, first=ts, last=ts,
                evidence=ev.get("raw", ""), fix="Confirm change ticket; remove the account if unknown."))
        elif act == "group_member":
            grp = ev.get("group", "")
            if grp.lower() in _PRIV_GROUPS:
                out.append(finding(
                    "priv_group", "high", f"{user} added to privileged group '{grp}'",
                    "Membership in this group grants root-equivalent access.", user=user,
                    host=ev.get("host", ""), count=1, first=ts, last=ts,
                    evidence=ev.get("raw", ""), fix=f"Verify; remove with 'gpasswd -d {user} {grp}'."))
        elif act == "user_del":
            out.append(finding(
                "account_created", "low", f"User deleted: {user}", "Account removal (possible cleanup).",
                user=user, host=ev.get("host", ""), count=1, first=ts, last=ts,
                evidence=ev.get("raw", "")))
        elif act == "cron_cmd":
            cmd = ev.get("cmd", "")
            if _SUSPICIOUS_CMD_RE.search(cmd) and cmd not in seen_cron:
                seen_cron.add(cmd)
                out.append(finding(
                    "cron_suspicious", "high", f"Suspicious cron job for {user}",
                    f"CMD={cmd[:200]}", user=user, host=ev.get("host", ""), count=1,
                    first=ts, last=ts, evidence=ev.get("raw", ""),
                    fix="Inspect crontab -l -u USER and /etc/cron.*; remove persistence."))
        if ts and act in ("ssh_accepted", "sudo_cmd", "su_ok", "user_add", "group_member"):
            if not (whs <= ts.hour < whe):
                off_hours[user or "?"].append(ev)
    for user, lst in sudo_fail.items():
        n = len(lst)
        sev = "high" if n >= 5 else "medium" if n >= 2 else "low"
        reasons = Counter(e.get("reason", "?") for e in lst)
        out.append(finding(
            "sudo_failure", sev, f"{n} failed sudo attempt(s) by {user or '?'}",
            "Reasons: " + ", ".join(f"{r} ×{c}" for r, c in reasons.most_common(3)),
            user=user, host=lst[0].get("host", ""), count=n, first=lst[0].get("ts"),
            last=lst[-1].get("ts"), evidence=lst[0].get("raw", ""),
            fix="Repeated sudo failures may indicate a compromised low-privilege account."))
    for user, lst in off_hours.items():
        acts = Counter(e.get("action") for e in lst)
        out.append(finding(
            "off_hours", "medium" if len(lst) >= 3 else "low",
            f"Off-hours activity by {user}: {len(lst)} event(s)",
            f"Outside {whs:02d}:00–{whe:02d}:00 — " + ", ".join(f"{a}×{c}" for a, c in acts.items()),
            user=user, host=lst[0].get("host", ""), count=len(lst), first=lst[0].get("ts"),
            last=lst[-1].get("ts"), evidence=lst[0].get("raw", "")))
    return out
