# 🦉 OLogX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OForensics-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-cyan?style=flat-square"/>
</p>

> **OLogX** — Security Log Analyzer / SIEM-lite

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OLogX is a security log analyzer (SIEM-lite) that streams auth, syslog, Apache/Nginx, journalctl text, JSON-lines, and key=value logs. It detects brute-force, spray, privilege changes, web probes, and more; matches IOCs; builds timelines and stats; and exports TXT, CSV, or JSON with optional baseline/diff.

---

## ✨ Features

- Streaming ingest of auth.log/syslog/secure, Apache/Nginx access+error, journalctl text, JSON-lines, key=value (plain or .gz)
- Parsers for sshd, sudo, su, cron, PAM, user/group changes, combined access, and web error formats
- Detections: brute-force bursts, password spray, success-after-failure, root SSH, sudo failures, scanner UAs, sensitive path probes, 4xx/5xx spikes
- IOC matcher for IP/CIDR/domain/hash lists; merged multi-file timeline with host/user/IP/service and `--since` filters
- Stats with top talkers/URIs/status/users, offline geo class, and ASCII hourly histogram
- Baseline digests + spike diff; TXT/CSV/JSON export; CLI and interactive menu

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OLogX -f /var/log/auth.log --ssh --since 24h
./OLogX -d ./logs --web --ioc iocs.txt --json -o findings.json
./OLogX -f access.log --stats --timeline --fail-on high
./OLogX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OLogX --help   # watch every network call
firejail --net=none ./OLogX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
