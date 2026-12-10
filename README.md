<h1 align="center">🦉 OCupsX</h1>

<p align="center"><b>CUPS Printing-Service Configuration Auditor</b><br/>
cupsd.conf · cups-files.conf · printers · cups-browsed (CVE-2024-47176) · CWE / ATT&CK mapping · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCupsX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems and configurations you own or are authorised to assess. OCupsX is offline and read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCupsX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCupsX reads a CUPS printing-service configuration **offline** and reports where it
is dangerous. It ships its own stdlib directive / `<Block>` parser (Location, Policy,
Limit, Printer, Class, Subscription) with line tracking, so it needs neither a running
`cupsd` nor any third-party library — point it at a `ServerRoot`, individual config
files, or let it discover configs on the host.

It covers the whole CUPS config family and maps each finding to a **CWE and MITRE
ATT&CK** technique, with an overall **A+..F** grade.

---

## 💭 Why I built this

CUPS is one of those services that's quietly running on far more machines than anyone
remembers, and its config is a thicket of `<Location>` and `<Policy>` blocks where one
stray `Allow all` turns a print server into an open door. When the cups-browsed
`CVE-2024-47176` chain dropped, I went looking for a quick way to tell, across a fleet,
which boxes were actually exposed — and ended up grepping config files by hand, which
is exactly the kind of thing I shouldn't trust myself to do under time pressure. So I
wrote OCupsX to parse the CUPS config properly, know the dangerous directives cold, and
grade a config the way I would in a review — offline, with nothing to install, on a box
where I might only have Python. The hardened templates are the other half: once it tells
you what's wrong, it hands you a sane baseline to replace it with.

---

## ✨ Features

- **cupsd.conf** — `Listen` / port 631 exposure, `ServerAlias *`, Location / Order /
  Allow ACL evaluation, remote admin, Policy / Limit operation authorisation,
  `AuthType`, `DefaultEncryption`, `SSLOptions`, Browsing, logging and limits.
- **cups-files.conf** — `FileDevice`, `SystemGroup`, `User` / `Group`, `RemoteRoot`,
  sandboxing, file / log permissions, spool dirs, `ServerKeychain` private keys.
- **printers.conf / classes.conf** — shared queues, `DeviceURI` credentials (masked),
  `file:` devices, plaintext backends, `OpPolicy`.
- **client.conf** — `Encryption`, `ValidateCerts`, `AllowAnyRoot`, `AllowExpiredCerts`,
  `TrustOnFirstUse`, legacy SSL.
- **cups-browsed.conf** — remote `cups` protocol (the **CVE-2024-47176** chain),
  `BrowseAllow`, auto-created / re-shared queues.
- **Hygiene & permissions** across all files; secrets masked in output.
- **Discovery** — `--root` offline filesystem root and host `--scan`.
- **Reports** — TXT, Markdown, JSON, CSV, SARIF.
- **CI gates** — `--fail-on` / `--min-severity`.
- **Hardened templates** — emit safe baseline configs with `--template`.
- **Self-test** — `--demo` (exits 3 if a detection is missed).

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCupsX` from the
[v1.0 release](https://github.com/owlsecx/OCupsX/releases/tag/v1.0):

```bash
chmod +x OCupsX
./OCupsX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCupsX.git
cd OCupsX
python3 -m ocupsx --help        # run in place
pip install .                  # or install the `ocupsx` command
```

---

## 🚀 Usage

```bash
OCupsX                                                 # interactive menu
OCupsX /etc/cups                                       # audit a CUPS ServerRoot
OCupsX --cupsd /etc/cups/cupsd.conf --files /etc/cups/cups-files.conf
OCupsX --browsed /etc/cups/cups-browsed.conf           # CVE-2024-47176 exposure
OCupsX --root /mnt/image                               # offline image / rootfs
OCupsX --scan                                          # discover configs on this host
OCupsX /etc/cups --sarif -o ocupsx.sarif --min-severity medium --fail-on high
OCupsX --list-rules --format md
OCupsX --explain OCP-011
OCupsX --template cupsd > cupsd.conf.hardened
OCupsX --demo                                          # self-test (exit 3 on a miss)
OCupsX --version
```

Exit codes: `0` ok · `1` error · `2` `--fail-on` threshold reached · `3` self-test failed.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ocupsx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OCupsX.desktop
ocupsx/
ocupsx/__init__.py
ocupsx/__main__.py
ocupsx/ansi_colour_system.py
ocupsx/audit_orchestration_scoring.py
ocupsx/cli_mode.py
ocupsx/configuration.py
ocupsx/demo_self_test.py
ocupsx/derived_state.py
ocupsx/discovery.py
ocupsx/entry_point.py
ocupsx/finding_model.py
ocupsx/hardened_templates.py
ocupsx/interactive_modules.py
ocupsx/knowledge_base.py
ocupsx/menu.py
ocupsx/network_acl_helpers.py
ocupsx/parser.py
ocupsx/path_helpers_root_aware.py
ocupsx/rendering.py
ocupsx/rule_catalogue.py
ocupsx/save_clipboard.py
ocupsx/secret_masking.py
ocupsx/summary.py
ocupsx/ui_primitives.py
```

---

## 🔍 Transparency

OCupsX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OCupsX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OCupsX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
