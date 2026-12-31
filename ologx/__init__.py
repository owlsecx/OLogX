# OLogX — Security Log Analyzer / SIEM-lite
# Streaming ingest of auth / syslog / secure, Apache & Nginx access
# and error logs, journalctl exports, JSON-lines and key=value logs
# (plain, gzip, bzip2 or xz), parsed per source and merged into one timeline.
# Detects SSH brute-force and password spray, success-after-failure,
# new users / sudo-group changes, root SSH login, scanner UAs,
# sensitive-path probes, 4xx/5xx spikes, proxy abuse, off-hours and
# clock-skew anomalies, matches IP/CIDR/domain/hash IOCs, builds
# stats and baseline digests with spike diff, and exports
# TXT / CSV / JSON / HTML. Streaming, never loading a file whole.
# Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
