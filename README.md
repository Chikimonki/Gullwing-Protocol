# 🦅 Gullwing Protocol — 9 Layered Binary Inspection Suite

<p align="center">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT">
  <img src="https://github.com/Chikimonki/Gullwing-Protocol/actions/workflows/main.yml/badge.svg" alt="Tests">
  <img src="https://img.shields.io/badge/CRA-Sep%2011%2C%202026-blue.svg" alt="CRA Ready">
  <img src="https://img.shields.io/badge/CISA-Submitted-green.svg" alt="CISA Submitted">
  <img src="https://img.shields.io/badge/Open%20Source-100%25-brightgreen.svg" alt="Open Source">
  <img src="https://img.shields.io/badge/Lua-74.7%25-blue.svg" alt="Lua">
  <img src="https://img.shields.io/badge/Zig-14.7%25-orange.svg" alt="Zig">
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20WSL%20%7C%20macOS-lightgrey.svg" alt="Platform">
  <img src="https://img.shields.io/badge/PRs-Welcome-brightgreen.svg" alt="PRs Welcome">
</p>

<p align="center">
  <strong>A complete security department in a box: detect, audit, comply, and explain —<br>fully open-source, fully air-gapped, running on your infrastructure.</strong>
</p>

<p align="center">
  <em>"The Cormorant dives. The Gullwing watches. The Kestrel carries. The Solver proves."</em>
</p>


> *"Lua is Portuguese for Moon. Moon is reflection."*

**Convergent Binary Intelligence Platform** — 9-layer analysis of ELF and PE executables in under 25ms. In-process. Local. Air-gapped. Open source.

[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![CISA Submitted](https://img.shields.io/badge/CISA-submitted-blue)](https://www.cisa.gov/resources-tools/services)
[![100% Open Source](https://img.shields.io/badge/stack-100%25%20open%20source-brightgreen)](#-100-open-source-stack)

## 🇪🇺 EU Cybersecurity Act (Revised 2026)

The European Commission's January 2026 cybersecurity package strengthens ICT supply chain security across 18 critical sectors. Gullwing directly supports:

- **Mandatory ICT supply chain derisking** — verify third-party binaries without source code access
- **European Cybersecurity Certification Framework (ECCF)** — generate evidence bundles for certification schemes
- **ENISA's reinforced role** — STIX 2.1 + CycloneDX exports for Member State coordination

[Read the EC press release →](https://ec.europa.eu/commission/presscorner/detail/en/ip_26_105)

---

## ⚡ CRA Deadline: September 11, 2026

The EU Cyber Resilience Act mandates **24-hour exploit reporting**. Gullwing detects supply chain changes in **2 seconds** and generates audit-ready evidence bundles automatically.

> *"Gullwing does not need access to original source code to verify an executable's compliance status."*

[See CRA Compliance Proof →](#-cra-compliance-proof)

---

## 🚀 Quick Start

```bash
# Analyze any binary (25ms static)
gullwing reflect /usr/bin/ls

# Monitor for supply chain changes (2s detection)
gullwing watch /usr/bin 5.0

# Start the real-time fleet bus
gullwing bus

# Start the WCC transformation API (PE→ELF + Punk-C)
luajit src/moabi-wcc-api.lua &

# Open the unified frontend
cd src/extension && python3 -m http.server 8080
# Then visit: http://127.0.0.1:8080/unified.html
```

---

## 🏛 CISA Compliance

Gullwing maps to **8/8 CISA-recommended no-cost cybersecurity services**:

| CISA Service | Gullwing Capability |
|-------------|---------------------|
| Vulnerability Scanning | SBOM + CVE cross-reference |
| Cyber Hygiene | Continuous filesystem monitoring |
| Supply Chain Risk Management | Binary delta + Ed25519 attestation |
| Incident Response | Automated quarantine + STIX 2.1 export |
| Threat Intelligence Sharing | STIX/TAXII + MISP compatible |
| Ransomware Readiness | ML model integrity guard |
| Cloud Security | Headscale fleet monitoring |
| ICS/OT Security | UEFI firmware extraction |
- **Component Security Advisories**: colibrì publishes [security advisories](https://github.com/JustVugg/colibri/security/advisories) for integrated components, supporting CRA vulnerability-handling requirements.
- **Reproducible Builds**: Kestrel engine binaries are reproducible from tagged sources, satisfying CRA integrity expectations.

📄 **CISA submission pending — adjudication in progress.**

---

## 📋 CRA Compliance Proof

Gullwing detects supply chain attacks at the binary level by comparing dependency trees:

```
Clean binary:    libc.so.6
Tampered binary: libc.so.6 + libcurl.so.4  ← DETECTED

Delta: 9 changes, weight 12.0, SUPPLY CHAIN CHANGE — NOTABLE
```

**Proof Bundle** (one click from the CRA Proof tab):
- Binary-level dependency delta
- CycloneDX 1.6 SBOM with dependency trees (CRA Annex VII)
- Syft package-level cross-validation
- CISA 8/8 service mapping
- UN R155/R156 vehicle ECU compliance

---

## 🌐 Cormorant Bus — Real-Time Fleet Communication

The fleet communicates in real-time via an Elixir/Phoenix PubSub bus:

```bash
gullwing bus                    # Start the fleet communication layer
curl localhost:4000/health      # Health check
curl localhost:4000/fleet       # Fleet status (all nodes)
```

**Architecture:**
- **Headscale** (BSD-3) — fully open-source control plane
- **Cormorant Bus** (Elixir/Phoenix PubSub) — real-time alert fan-out
- **Gullwing API** (LuaJIT FFI) — binary analysis engine
- **Unified Frontend** (HTML/JS) — browser dashboard

Alerts flow from Gullwing → Bus → Dashboard in microseconds. No polling. No delays.

---

## 🔬 The old 8-Layer Convergent Model

```
                     Target Binary
                           │
    ┌──────────────────────┼──────────────────────┐
    ▼                      ▼                      ▼
[1. IDENTITY]        [2. STRUCTURE]        [3. SEMANTICS]
(Path, Size, SHA256) (ELF Class, Sections) (Libraries, Symbols)
    │                      │                      │
    ├──────────────────────┼──────────────────────┘
    ▼                      ▼
[4. ENTROPY]         [5. MACHINE LEARNING]
(Global/Windowed)    (Weighted k-NN, 89.7% accuracy)
    │                      │
    ├──────────────────────┘
    ▼
[6. RUNTIME] ────────► [7. MEMORY] ────────► [8. MEMORY DIFF]
(Syscall Profile)    (Page Mappings)       (Disk vs Memory Δ)
    │                      │                      │
    └──────────┬───────────┴──────────────────────┘
               ▼
       [CONVERGENCE]
 (Risk & Novelty Verdict)
```

**No single layer is trusted.** The agreement between independent mirrors produces truth.

---

Now, 9 Layers

                     Target Binary
                           │
    ┌──────────────────────┼──────────────────────┐
    ▼                      ▼                      ▼
[1. IDENTITY]        [2. STRUCTURE]        [3. SEMANTICS]
(Path, Size, SHA256) (Headers, Sections)   (Libraries, Symbols)
    │                      │                      │
    ├──────────────────────┼──────────────────────┤
    ▼                      ▼                      ▼
[4. ENTROPY]         [5. MACHINE LEARNING]  [9. POLYGLOT ANALYSIS]
(Global/Windowed)    (Anomaly Detection)    (Multi-Reader Overlap)
    │                      │                      │
    ├──────────────────────┼──────────────────────┤
    ▼                      ▼                      │
[6. RUNTIME] ────────► [7. MEMORY] ────────► [8. MEMORY DIFF]
(Syscall Profile)    (Page Mappings)       (Disk vs Memory Δ)
    │                      │                      │
    └──────────┬───────────┴──────────────────────┘
               ▼
       [CONVERGENCE]
 (Risk & Novelty Verdict)

 ---

## 🧬 Key Capabilities

- **8-layer convergent analysis** — identity, structure, semantics, entropy, ML, runtime, memory, memory differential
- **WCC Binary Unlinking** — transform executables into callable shared libraries
- **Local LLM Analysis** — air-gapped AI security assessment (Phi-4-mini)
- **Continuous Monitoring** — real-time supply chain change detection (~2 seconds)
- **Automated Quarantine** — instant isolation of tampered binaries
- **Ed25519 Attestation** — cryptographic evidence for legal/compliance use
- **CycloneDX SBOM** — CRA-compliant software bill of materials
- **STIX 2.1 Export** — SOC/SIEM integration ready
- **UEFI Firmware Extraction** — embedded EFI executable carving
- **Vehicle ECU Protection** — UN R155/R156 ready
- **YARA Integration** — 10,000+ community rules + LLM rule generation
- **Cormorant Bus** — real-time fleet communication via Elixir/Phoenix PubSub
- **Headscale** — fully open-source fleet control plane (BSD-3)
- **Kestrel Engine** — embedded LLM inference via Zig FFI (Tier 0/1)
- **Assembly Golf** — learn binary analysis through play (arcade)
- **Cross-Platform** — Linux ELF + Windows PE from WSL
- **Cross-Architecture** — ARM, RISC-V, MIPS via QEMU
- **Reflexive Security** — the platform watches itself
- **9-layer convergent analysis** — identity, structure, semantics, entropy, ML, runtime, memory, memory differential, and **polyglot/multi-reader overlap detection** (defeating the "single-reading assumption" of standard tools).
  
---

## 📊 Performance

Full 9-layer analysis on `/usr/bin/ls` (142KB ELF64): **~25ms**

| Layer | Time |
|-------|------|
| Identity | ~10 ms |
| Structure | 0 ms(cached from identity) |
| Semantics | 0 ms(cached) |
| Entropy | 0 ms(cached) |
| ML Classification | ~7.48 ms |
| Runtime (strace) | ~452.51 ms |
| Memory inspection | ~65.28 ms |
| Memory differential | ~0.00 ms (disabled without --deep-memory) |
| Two-Reading Binary Analysis | /usr/bin/gnuls | 150,568 bytes (~147 KB) | ~562.78 ms
| Two-Reading Binary Analysis | /usr/bin/ls | 11,807,104 bytes (~11 MB)	| ~546.93 ms
| Two-Reading Binary Analysis | ls-zip | 11,352,487 bytes	| ~89.94 ms
| Two-Reading Binary Analysis | ls-chimera | 11,352,374 bytes	83.45 ms (static-only) | ~211.81 ms (full)
| Full 9-layer | total | ~562.78 ms

Static-only analysis: ~25ms. Fleet alert fan-out: microseconds.

---

## 🚀 The Unified Frontend

```
┌─────────────────────────────────────────────┐
│  🔍 Analyze    WCC + Gullwing + LLM        │
│  📊 Dashboard  Risk, Integrity, SBOM       │
│  🤖 MCP        AI Agent Tools              │
│  📡 Monitor    Real-Time Alert Feed        │
│  🧬 Metamorph  Opcode Similarity           │
│  🌐 Distributed Headscale Fleet             │
│  🏛 CISA       Compliance Report            │
│  📋 CRA Proof  Dependency Delta Evidence    │
│  🎮 Arcade      Assembly Golf               │
└─────────────────────────────────────────────┘
```

Open `http://127.0.0.1:8081/unified.html` after starting the API server.

---

## 🔧 Tech Stack

| Component | Technology | License |
|-----------|-----------|---------|
| Core Engine | Zig 0.13.0 → `libmoabi.so` | MIT |
| Orchestration | LuaJIT FFI | MIT |
| ML Classifier | Weighted k-NN (Welford normalization) | — |
| Emulation | QEMU user-mode | GPL 2.0 |
| LLM | Ollama + Phi-4-mini | MIT |
| Attestation | OpenSSL Ed25519 | Apache 2.0 |
| Frontend | Vanilla HTML/JS | — |
| Fleet Control | Headscale | BSD-3 |
| Fleet Bus | Elixir/Phoenix PubSub | Apache 2.0 |
| Binary Manipulation | WCC (Witchcraft Compiler Collection) | MIT |
| Embedded Engine | colibrì (Kestrel Tier 0/1) | Apache 2.0 |

**Zero cloud dependencies. Zero API keys. Fully air-gapped capable. 100% open-source stack.**

---

## 📦 Installation

```bash
git clone https://github.com/forgottennord-ship-it/GullWing.git
cd GullWing

# Train the ML model
luajit src/moabi-ml.lua train reports/training reports/system.model

# Start the API server
luajit src/moabi-serve.lua &

# Start the fleet bus (optional)
gullwing bus

# Open the frontend
cd src/extension && python3 -m http.server 8081
```

---

## 🏆 Recognition & Submissions

| Organization | Status |
|-------------|--------|
| 🇺🇸 CISA | No-Cost Cybersecurity Services — pending adjudication |
| 🇪🇺 ENISA | CVE Program compatible — STIX 2.1 + CycloneDX 1.6 |
| 🇨🇳 Alibaba | AI Innovation Competition — submitted |
| 🏛 Cyber On Board | Conference demo — supply chain attack detection |

---

## 🔗 Regulatory Compliance

| Framework | Coverage |
|-----------|----------|
| EU Cyber Resilience Act (CRA) | SBOM + attestation + continuous monitoring + 24h reporting |
| NIS2 Directive | Incident response + supply chain security |
| NIST SP 800-53 | System integrity + configuration management |
| CISA CPG | 8/8 cybersecurity performance goals |
| AI Act (EU) | Model-BOM + explainable confidence scores |
| UN R155/R156 | Vehicle ECU firmware verification |

---

## 🔓 100% Open-Source Stack

Every component is OSI-approved open source. No proprietary dependencies. Fully air-gapped capable.

---

## 🌐 Links

- **Repository:** github.com/Chikimonki/Gullwing-Protocol
- **CISA Listing:** Pending adjudication
- **ENISA:** CVE Program compatible — STIX 2.1 + CycloneDX 1.6
- **White Paper:** `docs/GULLWING-WHITEPAPER-v4.5.md`
- **Demo Videos:** [YouTube](https://youtu.be/bFVrP7GcWYM)
- **Arcade:** Assembly Golf — learn binary analysis through play

---

Gullwing is an open-source, air-gapped binary analysis suite. It reads
ELF and PE artifacts through multiple independent format readers,
compares their claims, and surfaces disagreement — the cases where a
single file admits more than one structural reading.

MIT licensed. No cloud. No API keys. Runs on hardware you control.

---

## Status

| | |
| :--- | :--- |
| **Version** | v4.2 (9-layer) |
| **Last verified** | 2026-12-09 |
| **Platforms** | Linux, WSL2 |
| **License** | MIT (core), WCC terms for `wcc` components |
| **Model integrity** | `ad894f0da68e6b6e4572a32b39d3e9b733a2095218043383ccc17ce7effbca34` |
| **Paper** | [Two-Reading Binary Analysis](docs/Two-Reading-Binary-Analysis-by-P.pdf) |

**What is proven, what is architectural, and what is planned** are
separated explicitly in [LIMITATIONS.md](src/LIMITATIONS.md). Read that
file before quoting any number from this README.

---

## The problem

Every binary is conventionally assumed to have **one** correct
structural reading. Standard tools — `file(1)`, `binwalk`, YARA,
ClamAV, archive modules in mainstream libraries — are built on that
assumption.

The assumption is false, and it is violated routinely by ordinary
software, not just by attackers. Applied to a stock Python 3.11
installation, Gullwing found **55 files that are simultaneously valid
PE executables and valid ZIP archives** — produced by setuptools
console-script launchers, invisible to every standard classifier.

The regulatory context makes this urgent. CRA Article 14 requires
manufacturers to maintain SBOMs, exercise due diligence, and report
exploited vulnerabilities. A regulator does not read your CI logs.
They want evidence about the artifact.

> Your pipeline secures what you build. Gullwing verifies what you
> received.

---

## What it is

Four components, one suite:

| Component | Role | Capabilities |
| :--- | :--- | :--- |
| **Cormorant** | Detective | 9-layer convergent binary analysis · polyglot detection · automated quarantine · CRA evidence generation |
| **Witchcraft Solver** | Auditor | Symbolic execution · concrete exploitation witnesses · works on stripped binaries |
| **Party Vault** | Compliance | KYC/AML · regulatory classification · LEI validation · audit trails |
| **Kestrel** | Analyst | Local-LLM analysis · plain-English explanations · air-gapped capable |

The core engine is **Zig → `libmoabi.so`** for compute, **LuaJIT FFI**
for orchestration, and a **reader layer** for format-agnostic structural
claims.

---

## Quick start

### Prerequisites

- WSL2 (Ubuntu 22.04+ recommended) or native Linux
- LuaJIT 2.1
- Zig 0.13 (pinned; see [docs/internal/ROADMAPv1.1.md](docs/internal/ROADMAPv1.1.md))
- Optional: `strace` for runtime telemetry, `readelf` for DT_NEEDED

### Build

```bash
git clone https://github.com/forgottennord-ship-it/GullWing.git
cd GullWing
make            # builds libmoabi.so and the CLI
```

### Install the CLI

```bash
ln -sf "$PWD/src/bin/gullwing-imperator.lua" ~/.local/bin/gullwing
# or via a wrapper if your LuaJIT is at a non-standard path
```

### Verify the installation

```bash
gullwing --help
gullwing reflect /usr/bin/ls | head -20
```

---

## Verified output

Every block below is copied from a real run on 2026-12-09. The fixture
SHA-256s are recorded so the result can be reproduced.

### Polyglot detection — coherent vs contested

```bash
$ gullwing readings src/testfiles/ls-zip
polyglot=true  readers=[elf,zip]  overlap_bytes=0  conflicts=0

$ gullwing readings src/testfiles/ls-chimera
polyglot=true  readers=[elf,zip]  overlap_bytes=57  conflicts=1
  0x00AD30D7-0x00AD310F  overlap   [elf,zip]
```

The clean ELF+ZIP polyglot (`ls-zip`, SHA `11e1b475...`) is classified
**NOTABLE (score 2)** — the two readers agree on layout.

The contested polyglot (`ls-chimera`, SHA `9042cd6d...`) is classified
**SUSPICIOUS (score 3)** — the ELF section-header table and the ZIP
central directory claim the same 57 bytes for different structures.

A clean control (`/usr/bin/ls`, SHA `f84e76ea...`) is classified
**CLEAR (score 0)**, `Polyglot: false`. No false positive.

That triple is the tool's design statement: convergence escalates on
**byte-level conflict**, not on format-blind signals.

### Toolchain discrimination — Rust vs GNU C

Ubuntu 25.10 ships uutils `rust-coreutils` as the default `ls`, with
GNU C versions available under `gnu*` prefixes. Two binaries, identical
name, identical purpose, near-identical syscall profile:

```bash
$ gullwing reflect /usr/bin/gnuls --json | jq '.semantics.strings'
{"has_gcc": false, "has_rust": false, "has_zig": false}

$ gullwing reflect /usr/bin/ls --json | jq '.semantics.strings'
{"has_gcc": false, "has_rust": true, "has_zig": false}

$ strings -a /usr/bin/gnuls | grep -c rustc
0
$ strings -a /usr/bin/ls | grep -c rustc
68
```

The 68 `rustc` strings in `ls` are compiled-in Rust source paths. The
tool discriminates two otherwise-indistinguishable binaries using only
metadata the linker left behind.

### CycloneDX SBOM

```bash
$ gullwing sbom /usr/bin --out /tmp/usrbin.sbom.json
  Components: 1040
    ELF:   790
    PE:    0
    Other: 250
  Dependency relationships: 786
```

786 of 790 ELF binaries report at least one `DT_NEEDED` edge. The 4
without are statically linked or have no dynamic section. Each edge is
independently verifiable with `readelf -d <binary>`.

---

## Commands

| Command | Purpose |
| :--- | :--- |
| `gullwing reflect TARGET [--json] [--static-only] [--deep-memory]` | 9-layer convergent analysis |
| `gullwing readings TARGET` | Two-reading polyglot detection |
| `gullwing delta OLD.json NEW.json` | Supply-chain differential |
| `gullwing compare A.json B.json` | Cross-vendor equivalence score |
| `gullwing sbom DIR [--recursive] [--out PATH]` | CycloneDX 1.6 SBOM |
| `gullwing modelbom MODEL [--out PATH]` | Model-BOM with explainability |
| `gullwing attest sign\|verify\|publish` | Cryptographic evidence signing |
| `gullwing watch DIR [THRESHOLD]` | Continuous monitoring with auto-delta |
| `gullwing train DIR OUT \| validate MODEL \| classify MODEL TARGET` | ML lifecycle |
| `gullwing serve [--port PORT] [--no-browser]` | Launch API + UI |

`gullwing reflect --json` emits pure JSON to stdout. Everything else is
human-readable. Every command supports `--help`.

---

## Architecture

### The nine layers

`reflect` runs nine independent analyses and records each one's
contribution in an introspection block:

```
identity · structure · readings · semantics · entropy_profile
· ml · runtime · memory · memory_differential
```

`Completeness: 9/9 layers (100%)` appears in every report. A layer that
cannot run reports `skipped` with a reason — never silently absent.

### The reader layer

Structural claims are produced by **readers**, not by a monolithic
parser. Current readers:

| Reader | Claims |
| :--- | :--- |
| `elf` | `e_ident`, `phdr_table`, `shdr_table`, section content ranges |
| `pe` | DOS header, COFF header, section table, imports |
| `zip` | local file headers, central directory, EOCD |
| `pdf` | xref table, trailer, object streams |
| `gguf` | header, tensor info blocks |

A reader emits `{ format_id, version, claims: [{ start, end, kind, confidence }] }`.
The comparator asks whether independent readers' claims **overlap**.
Overlap is evidence; agreement is not.

### Convergence

No single layer is trusted. A verdict is a weighted combination where:

- Conflicting structural claims from two readers → escalate
- Single-reader claims → informational
- ML anomaly without independent corroboration → **weight 0**, never escalates
- ML anomaly with independent corroboration → weight +1

The ML layer is deliberately informational. It reports what it cannot
classify rather than inventing a label. See L-002 and L-005 in
[LIMITATIONS.md](src/LIMITATIONS.md).

---

## Limitations

This tool is honest about what it cannot do. The canonical list is
[src/LIMITATIONS.md](src/LIMITATIONS.md) — read it before citing any
number from this README.

Summary of current open items:

| ID | Summary | Status |
| :--- | :--- | :--- |
| L-001 | Format-blind signals (`non-ELF`, `extreme entropy`) no longer contribute to risk | Implemented |
| L-002 | ML class labels collapse on homogeneous training sets; anomaly treated as informational | Open (training data) |
| L-003 | Corpus v1 is one ecosystem (Python 3.11) | Open (scope) |
| L-004 | ZIP EOCD scan can false-positive on embedded `PK` in PE strings | Open |
| L-005 | ML layer is architectural readiness, not analytical contribution | Architectural finding |
| L-006 | Packed/compressed executables trigger NOTABLE ML+entropy, correctly | Accepted behaviour |
| L-007 | Toolchain detection is metadata-honest, validated on `gnuls` vs `ls` | Validation, not a bug |
| L-008 | SBOM dependency graph sparse before DT_NEEDED reader (6/790) | Fixed: 786/790 |
| L-009 | `moabi-features` does not populate ELF section/import/export counts | Open |
| L-010 | `novelty_ratio` inconsistent across runs on identical input | Open |

Any claim in this README that conflicts with LIMITATIONS.md is wrong;
LIMITATIONS.md wins.

---

## Paper

**Two-Reading Binary Analysis by P.** — [PDF](docs/Two-Reading-Binary-Analysis-by-P.pdf)

The paper establishes the concept and the corpus-scale result: 55
polyglots across 53,509 files from a stock Python 3.11 installation,
invisible to every standard classifier. This repository implements that
concept, with the test fixtures and reproducibility notes to support
each claim.

**ArXiv submission:** pending.

---

## Repository layout

```
src/
  bin/                    CLI entry points (gullwing-imperator.lua)
  readers/                Format readers (elf, pe, zip, pdf, gguf)
  moabi-*.lua             Analytical modules
  gullwing-*.lua          Frontend / orchestration modules
  extension/              Web UI (unified.html, arcade.html)
  testfiles/              Pinned test fixtures
  LIMITATIONS.md          Canonical limitations record
arcade/                   Educational games (optional)
docs/                     Whitepaper, paper, internal design notes
prime-agent/skills/       Python skill wrapper (verify_binary)
releases/                 Signed release artifacts and proof bundles
```

---

## Verification log

This section is updated after each round of changes. It exists so
future readers can see what was checked when.

**2026-12-09**
- `reflect` — 9/9 layers on `ls-chimera`, `ls-zip`, `/usr/bin/ls`, `/usr/bin/gnuls`
- `readings` — polyglot discrimination verified (0 vs 57 byte overlap)
- `delta` — self-compare IDENTICAL; cross-compare "hash changed, no structural differences"
- `sbom` — 1040 components, 786 dependency edges on `/usr/bin`
- `modelbom` — 347 samples, 28 classes, 91.4% baseline, cutoff 4.5009
- Model integrity: SHA-256 match across archive and working tree

**2026-11-29**
- CISA-submitted 8-layer archive preserved as reference
- All hardcoded `/mnt/d/moabi` paths replaced with script-relative resolution
- CLI argument shifting fixed in `gullwing-imperator.lua`

---

## Contributing

The most useful contributions right now:

1. **New readers** for formats not yet covered — Go `pclntab`, PyInstaller
   PKG archives, .NET CLI headers, GnuCOBOL `libcob` symbols. The
   reader contract is documented in `src/readers/README.md`.
2. **Corpus expansion** — see L-003. Any ecosystem with reproducible
   installation steps is welcome.
3. **Fixture pairs** — every reader should have a positive fixture and a
   negative fixture, both SHA-pinned.

Please open an issue before starting on a reader; the contract may
change.

---

## License

MIT for all new code. `wcc` components retain the Witchcraft Creative
Commons terms. See [LICENSE](LICENSE) and [src/LICENSE](src/LICENSE).

---

*Pan Enterprises — Liverpool — demo `bFVrP7GcWYM`*
*Submitted: CISA, ENISA, NCSC*
```
```
