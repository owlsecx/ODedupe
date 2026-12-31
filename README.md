<h1 align="center">🦉 ODedupe</h1>

<p align="center"><b>Duplicate File Hunter</b><br/>
Scan · Verify · Fuzzy · Hardlink-aware · Plan · Baseline · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODedupe/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only files and systems you own or have explicit
> permission to review. ODedupe is read-only and never deletes anything itself.

---

## 📌 Overview

> 🔓 **ODedupe is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODedupe is an offline duplicate-file hunter written in Go. It walks a directory
tree, hashes files (sha256 by default, with a fast head-hash pre-filter), and
groups byte-identical copies — while staying hardlink- and symlink-aware so it
never counts shared storage as waste. It can also find *near*-duplicates by
filename and content similarity, grade the tree from A+ to F by wasted space,
flag duplicated secrets and keys, and write a **reviewable** delete / hardlink /
move plan as a shell script (it never deletes anything itself). Reports export as
`txt`, Markdown, JSON, CSV or SARIF. Everything runs from an interactive menu, or
straight from the command line for scripts and CI.

---

## 💭 Why I built this

Duplicate files pile up quietly — downloads, backups, exported photos, copied
project folders — and most "cleaners" either phone home or delete things behind
your back. I wanted the opposite: a tool that runs entirely offline, proves two
files are identical byte-for-byte before ever calling them duplicates, understands
that a hardlink is not wasted space, and hands me a script I can *read* before a
single file is touched. That is ODedupe.

— Khaled.s.Haddad

---

## ✨ Features

- **Accurate scanning** — sha256 / sha1 / md5, a head-hash pre-filter for speed,
  parallel hashing workers, size and extension filters, and optional byte-for-byte
  verification to rule out hash collisions
- **Hardlink- & symlink-aware** — shared inodes are not counted as reclaimable
  waste; waste figures reflect what you can actually recover
- **Near-duplicate (fuzzy) detection** — Jaccard / trigram / Levenshtein similarity
  for files that are alike but not byte-identical
- **Reviewable action plans** — generate a `delete`, `hardlink` or `move` plan as a
  shell script where every action is `cmp`-guarded; **nothing is ever auto-executed**
- **Keeper strategies** — keep-oldest, keep-newest, keep-shortest-path, or always
  keep copies under a preferred prefix
- **Insight** — per-extension and per-directory hot-spots, fully-duplicated
  directory detection, size histogram, largest-duplicates and empty-file counts
- **Baselines** — save a content manifest and diff a tree against it later
- **Security awareness** — flags duplicated keys, credentials and other sensitive
  files, with MITRE ATT&CK / CWE tagging and A+..F grading
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif`
- **Interactive menu** with an in-app help page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary
- **HTML report** — one self-contained page, the ending of `--output` decides the format
- **No grade for nothing** — a missing or unreadable folder is an error

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODedupe` from the
[v2.0.0 release](https://github.com/owlsecx/ODedupe/releases/tag/v2.0.0):

```bash
chmod +x ODedupe
./ODedupe
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODedupe.git
cd ODedupe
go build -o ODedupe .
./ODedupe
# or install it into your Go bin directory:
go install github.com/owlsecx/ODedupe@latest
```

---

## 🚀 Usage

Launch `ODedupe` with no arguments for the interactive menu, or drive it from the
command line. The CLI is read-only and never deletes anything:

```bash
# scan Downloads for duplicates ≥ 1 MB, including near-duplicates
ODedupe --path ~/Downloads --min-size 1M --fuzzy

# scan a data tree and write a reviewable hardlink plan (does not run it)
ODedupe --path /data --plan hardlink --script plan.sh

# export duplicate groups as JSON for another tool
ODedupe --path . --format json --output dups.json

# save a baseline manifest now, and diff against it later
ODedupe --path /srv --manifest srv.manifest
ODedupe --path /srv --baseline srv.manifest

# add extension / directory hot-spots and a size histogram
ODedupe --path ~/Pictures --ext-stats --dir-stats --histogram

# see it work on synthetic temp files
ODedupe --demo

ODedupe --path ~/Downloads --output dups.html        # page with all groups
```

Run `ODedupe --help` for every flag.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and demo
ui.go          terminal colours, banner, prompts, menu and tables
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
util.go        hashing math, entropy, sizes, tables and formatting helpers
mitre.go       MITRE ATT&CK and CWE reference tables
scan.go        directory walk, hashing, duplicate grouping, parallel workers
dupreport.go   dedupe-specific report building and sensitive-file detection
plan.go        delete / hardlink / move plan and reviewable script generation
fuzzy.go       near-duplicate detection (Jaccard, trigrams, Levenshtein)
verify.go      byte-for-byte group verification
groups.go      group listing, waste refinement and JSON/CSV group export
stats.go       extension / directory / size / age statistics
manifest.go    content manifest save, load and baseline diff
reference.go   duplicate-prone file-type guidance and health card
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    demo and built-in self-tests
html.go, htmlreport.go   HTML report
```

---

## 🔍 Transparency

ODedupe is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It never contacts the network and uses only the Go standard library; it reads the
files you point it at and writes a report (or a plan script you must run yourself)
only when you ask. It never deletes anything. Verify it yourself — read `scan.go`
and `plan.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODedupe/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
