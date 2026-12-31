from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .event_model import new_event
from .ip_helpers import _IPV4_RE, norm_ip
from .time_parsing import parse_iso_ts, parse_syslog_ts

# ═══════════════════════════════════════════════════════════════
# PARSERS — SYSLOG FAMILY (auth.log, syslog, secure, journalctl)
# ═══════════════════════════════════════════════════════════════


#   Jan  5 03:14:07 host sshd[123]: message
_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")

#   2026-10-14T03:14:07.123456+03:00 host sshd[123]: message  (rsyslog high-precision)
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")

_SSH_FAILED_RE = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam|none|hostbased) for "
    r"(?P<invalid>invalid user )?(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)")      # a name can hold " from 1.2.3.4" too: the last one is meant
_SSH_ACCEPT_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>.+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_INVALID_RE = re.compile(
    r"[Ii]nvalid user (?P<user>.*) from (?P<ip>[0-9a-fA-F:.%\w-]+)(?: port (?P<port>\d+))?\s*$")
_SSH_DISCONNECT_RE = re.compile(
    r"(?:Disconnected from|Connection closed by|Received disconnect from)"
    r"(?: (?:invalid|authenticating) user (?P<user>\S+))? (?P<ip>[0-9a-fA-F:.]+)"
    r"(?: port (?P<port>\d+))?")
_SSH_MAXAUTH_RE = re.compile(
    r"(?:maximum authentication attempts exceeded|Too many authentication failures) for "
    r"(?:invalid user )?(?P<user>.+) from (?P<ip>\S+)")
_SSH_REPEAT_RE = re.compile(r"message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*)\]$")
_SSH_NOID_RE = re.compile(r"Did not receive identification string from (?P<ip>\S+)")
_SSH_BADPROTO_RE = re.compile(
    r"(?:Bad protocol version identification|banner exchange: Connection from) .*?(?P<ip>\d+\.\d+\.\d+\.\d+)")

_PAM_FAIL_RE = re.compile(
    r"pam_unix\((?P<svc>[^:)]+):auth\): authentication failure;.*?"
    r"(?:rhost=(?P<ip>\S*))?(?:\s+user=(?P<user>\S+))?\s*$")
_PAM_SESSION_RE = re.compile(
    r"pam_unix\((?P<svc>[^:)]+):session\): session (?P<state>opened|closed) for user "
    r"(?P<user>[^\s(]+)(?:\(uid=\d+\))?(?: by (?P<by>\S+))?")

_SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<fail>\d+ incorrect password attempts?|"
    r"user NOT in sudoers|command not allowed|a password is required) ; )?"
    r"(?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ;(?: GROUP=\S+ ;)?(?: TSID=\S+ ;)?(?: ENV=.*? ;)?"
    r"(?: COMMAND=(?P<cmd>.*))?")
_SU_RE = re.compile(
    r"(?:\(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)|"
    r"(?P<fail>FAILED su|FAILED SU) (?:\(to (?P<target2>\S+)\) )?(?P<user2>\S+)? ?on (?P<tty2>\S+))")
_SU_PAM_RE = re.compile(r"Successful su for (?P<target>\S+) by (?P<user>\S+)")
_CRON_RE = re.compile(r"\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)\s*$")
_USERADD_RE = re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
_GROUPADD_RE = re.compile(r"new group: name=(?P<group>[^,]+), GID=(?P<gid>\d+)")
_USERMOD_RE = re.compile(
    r"(?:add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'|"
    r"adding user '?(?P<user2>[^' ]+)'? to group '?(?P<group2>[^' ]+)'?)")
_USERDEL_RE = re.compile(r"delete user '(?P<user>[^']+)'")
_PASSWD_RE = re.compile(r"password changed for (?P<user>\S+)")

_PRIV_GROUPS = {"sudo", "wheel", "admin", "root", "adm", "docker", "lxd", "shadow", "disk"}

def _prog_service(prog: str) -> str:
    p = prog.lower()
    if p.startswith("sshd"):
        return "sshd"
    for s in ("sudo", "su", "cron", "crond", "useradd", "usermod", "groupadd", "userdel",
              "passwd", "chpasswd", "systemd-logind", "login", "gdm", "kernel", "nginx",
              "apache2", "httpd", "systemd"):
        if p == s or p.startswith(s + "-") or p.startswith(s + "["):
            return "cron" if s == "crond" else s
    return p

def parse_auth_message(ev: Dict[str, Any], prog: str, msg: str) -> Dict[str, Any]:
    """Classify an auth/syslog message body into kind/action/user/ip."""
    svc = _prog_service(prog)
    ev["service"] = svc
    ev["msg"] = msg
    m = _SSH_REPEAT_RE.search(msg)
    if m:
        msg = m.group("msg")
        ev["repeat"] = int(m.group("n"))
    if svc == "sshd":
        ev["kind"] = "auth"
        m = _SSH_FAILED_RE.search(msg)
        if m:
            ev.update(action="ssh_failed", user=m.group("user"), ip=m.group("ip"),
                      port=m.group("port"), method=m.group("method"))
            if m.group("invalid"):
                ev["invalid"] = True
            return ev
        m = _SSH_ACCEPT_RE.search(msg)
        if m:
            ev.update(action="ssh_accepted", user=m.group("user"), ip=m.group("ip"),
                      port=m.group("port"), method=m.group("method"))
            return ev
        m = _SSH_MAXAUTH_RE.search(msg)
        if m:
            ev.update(action="ssh_maxauth", user=m.group("user"), ip=m.group("ip"))
            return ev
        m = _SSH_INVALID_RE.search(msg)
        if m:
            ev.update(action="ssh_invalid_user", user=m.group("user"), ip=m.group("ip"),
                      port=m.group("port") or "")
            return ev
        m = _SSH_NOID_RE.search(msg) or _SSH_BADPROTO_RE.search(msg)
        if m:
            ev.update(action="ssh_noident", ip=m.group("ip"))
            return ev
        m = _PAM_FAIL_RE.search(msg)
        if m:
            ev.update(action="pam_failure", ip=m.group("ip") or "", user=m.group("user") or "")
            return ev
        m = _SSH_DISCONNECT_RE.search(msg)
        if m:
            ev.update(action="ssh_disconnect", ip=m.group("ip"), user=m.group("user") or "",
                      port=m.group("port") or "")
            return ev
        m = _PAM_SESSION_RE.search(msg)
        if m:
            ev.update(action=f"session_{m.group('state')}", user=m.group("user"))
            return ev
        ev["action"] = "ssh_other"
        return ev
    if svc == "sudo":
        ev["kind"] = "priv"
        m = _SUDO_RE.search(msg)
        if m:
            ev.update(user=m.group("user"), target=m.group("target"),
                      cmd=(m.group("cmd") or "").strip(), tty=m.group("tty"))
            ev["action"] = "sudo_fail" if m.group("fail") else "sudo_cmd"
            if m.group("fail"):
                ev["reason"] = m.group("fail")
            return ev
        m = _PAM_FAIL_RE.search(msg)
        if m:
            ev.update(action="sudo_fail", user=m.group("user") or "", reason="pam auth failure")
            return ev
        m = _PAM_SESSION_RE.search(msg)
        if m:
            ev.update(action=f"session_{m.group('state')}", user=m.group("by") or m.group("user"),
                      target=m.group("user"))
            return ev
        ev["action"] = "sudo_other"
        return ev
    if svc == "su":
        ev["kind"] = "priv"
        m = _SU_PAM_RE.search(msg)
        if m:
            ev.update(action="su_ok", user=m.group("user"), target=m.group("target"))
            return ev
        m = _SU_RE.search(msg)
        if m:
            if m.group("fail"):
                ev.update(action="su_fail", user=m.group("user2") or "",
                          target=m.group("target2") or "root")
            else:
                ev.update(action="su_ok", user=m.group("user"), target=m.group("target"))
            return ev
        m = _PAM_FAIL_RE.search(msg)
        if m:
            ev.update(action="su_fail", user=m.group("user") or "", target="root")
            return ev
        m = _PAM_SESSION_RE.search(msg)
        if m:
            ev.update(action=f"session_{m.group('state')}", user=m.group("by") or "",
                      target=m.group("user"))
            return ev
        ev["action"] = "su_other"
        return ev
    if svc == "cron":
        ev["kind"] = "cron"
        m = _CRON_RE.search(msg)
        if m:
            ev.update(action="cron_cmd", user=m.group("user"), cmd=m.group("cmd"))
        else:
            ev["action"] = "cron_other"
        return ev
    if svc in ("useradd", "usermod", "groupadd", "userdel", "passwd", "chpasswd", "adduser"):
        ev["kind"] = "account"
        m = _USERADD_RE.search(msg)
        if m:
            ev.update(action="user_add", user=m.group("user").strip(), uid=m.group("uid"))
            return ev
        m = _USERMOD_RE.search(msg)
        if m:
            ev.update(action="group_member", user=m.group("user") or m.group("user2") or "",
                      group=m.group("group") or m.group("group2") or "")
            return ev
        m = _GROUPADD_RE.search(msg)
        if m:
            ev.update(action="group_add", group=m.group("group").strip())
            return ev
        m = _USERDEL_RE.search(msg)
        if m:
            ev.update(action="user_del", user=m.group("user"))
            return ev
        m = _PASSWD_RE.search(msg)
        if m:
            ev.update(action="passwd_change", user=m.group("user"))
            return ev
        ev["action"] = "account_other"
        return ev
    # generic PAM failures from other services (login, gdm, vsftpd ...)
    m = _PAM_FAIL_RE.search(msg)
    if m:
        ev.update(kind="auth", action="pam_failure", ip=m.group("ip") or "",
                  user=m.group("user") or "")
        return ev
    m = _PAM_SESSION_RE.search(msg)
    if m:
        ev.update(kind="auth", action=f"session_{m.group('state')}", user=m.group("user"))
        return ev
    ev["kind"] = "system"
    ev["action"] = "message"
    ip = _IPV4_RE.search(msg)
    if ip:
        ev["ip"] = ip.group(0)
    return ev

def parse_syslog_line(line: str) -> Optional[Dict[str, Any]]:
    m = _SYSLOG_RE.match(line)
    if m:
        ts = parse_syslog_ts(m.group("mon"), m.group("day"), m.group("hms"))
    else:
        m = _ISO_SYSLOG_RE.match(line)
        if not m:
            return None
        ts = parse_iso_ts(m.group("ts"))
    ev = new_event(ts=ts, host=m.group("host"), fmt="syslog")
    ev["pid"] = m.group("pid") or ""
    ev["year_assumed"] = m.re is _SYSLOG_RE
    ev = parse_auth_message(ev, m.group("prog"), m.group("msg"))
    ev["ip"] = norm_ip(ev["ip"]) if ev["ip"] else ""
    return ev
