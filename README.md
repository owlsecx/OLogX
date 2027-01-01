<h1 align="center">🦉 OLogX</h1>

<p align="center"><b>Security Log Analyzer / SIEM-lite</b><br/>
streaming ingest · SSH / sudo / web parsers · brute-force & spray detection · IOC · timeline · baseline diff</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OLogX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only logs from systems you own or are explicitly permitted to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OLogX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OLogX is a lightweight SIEM that works off static log files. It streams in
auth / syslog / secure logs, Apache & Nginx access and error logs, journalctl
text exports, JSON-lines and key=value logs — plain or gzip, line by line,
never loading a file whole — parses each source, merges them into a single
timeline, and runs a detection engine for the common host and web attack
patterns. It matches IOC lists, builds statistics and daily baseline digests
with a spike diff, and exports TXT / CSV / JSON.

---

## 💭 Why I built this

Incident triage usually starts with a pile of log files and no SIEM. I wanted
one offline tool that ingests the messy real formats (gzip rotations included),
correlates them on one timeline, and surfaces the things that matter — a
brute-force burst, a password spray, a success right after a wall of failures, a
new UID 0 user, a scanner walking `.env` and `wp-login`, a 5xx spike — scored and
exportable, without standing up a stack.

---

## ✨ Features

- **Streaming ingest** — auth.log / syslog / secure, Apache/Nginx access & error,
  journalctl, JSON-lines, key=value; plain, **gzip**, bzip2 or xz, never loaded whole;
  says which lines and files it could not read or understand
- **Parsers** — sshd (failed / accepted / invalid user / preauth), sudo, su,
  cron, PAM, useradd / groupadd / usermod, access logs, web error logs
- **Detections** — brute-force bursts (threshold/window), password spray,
  success-after-failure, new user / sudo-group changes, root SSH login, sudo
  failures, scanner User-Agents, sensitive-path probes, 4xx/5xx spikes, proxy /
  CONNECT abuse, off-hours activity, clock-skew / out-of-order timestamps
- **IOC matcher** — IP / CIDR / domain / hash lists
- **Merged timeline** with host / user / IP / service filters and `--since`
- **Stats** — top talkers, URIs, status codes, users, offline geo class
  (private / public / bogon), ASCII hourly histogram
- **Baseline** daily digests + spike **diff**
- **Exports** — TXT / CSV / JSON / HTML, save-location chooser, clipboard copy
- Interactive menu-driven TUI and a full non-interactive CLI, `--fail-on` gate

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OLogX` from the
[v2.0.0 release](https://github.com/owlsecx/OLogX/releases/tag/v2.0.0):

```bash
chmod +x OLogX
./OLogX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OLogX.git
cd OLogX
python3 -m ologx --help        # run in place
pip install .                  # or install the `OLogX` command
```

---

## 🚀 Usage

```bash
OLogX                                              # interactive menu
OLogX -f /var/log/auth.log --ssh                   # SSH / auth analysis
OLogX -f /var/log/nginx/access.log --web           # web analysis
OLogX -d /var/log --stats --timeline               # whole dir, stats + timeline
OLogX -f auth.log --ioc iocs.txt                   # IOC matching
OLogX -d /var/log --since "2h" --json -o out.json  # last 2h, JSON export
OLogX -d /var/log -o report.html                   # page with findings and stats
OLogX -d /var/log --save-baseline today            # baseline digest
OLogX -d /var/log --diff today --fail-on high      # spike diff + CI gate
OLogX --version            # print version and exit
```

`--help` lists every option. Exit codes: 0 fine, 1 error or a log that could not be read or understood,
2 `--fail-on` reached or wrong option.

---

## 🗂️ Project layout

A Python package (`ologx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OLogX.desktop
ologx/
ologx/__init__.py
ologx/__main__.py
ologx/analysis_driver.py
ologx/banner.py
ologx/baseline_diff.py
ologx/cli_non_interactive_mode.py
ologx/colour_design_system.py
ologx/config.py
ologx/detect_auth.py
ologx/detect_time.py
ologx/detect_web.py
ologx/entry_point.py
ologx/event_model.py
ologx/export.py
ologx/filters_pipeline.py
ologx/finding_model.py
ologx/htmlkit.py
ologx/identity_constants.py
ologx/ingest.py
ologx/interactive_modules.py
ologx/interrupt.py
ologx/ioc.py
ologx/ip_helpers.py
ologx/main_menu.py
ologx/parsers_structured.py
ologx/parsers_syslog.py
ologx/parsers_web.py
ologx/rendering.py
ologx/report_actions.py
ologx/save_clipboard.py
ologx/session_state.py
ologx/statistics.py
ologx/time_parsing.py
ologx/ui_primitives.py
```

---

## 🔍 Transparency

OLogX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OLogX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
