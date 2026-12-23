# 🦅 Gullwing Protocol — The Cormorant

> *"The Cormorant dives. The Gullwing watches. The Kestrel carries. The Solver proves."*
> *"Lua is Portuguese for Moon. Moon is reflection."*

![MIT License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL2-lightgrey.svg)
![Open Source](https://img.shields.io/badge/Open%20Source-100%25-brightgreen)
![CRA Ready](https://img.shields.io/badge/Compliance-EU%20CRA%202026-blue)
![CISA Submitted](https://img.shields.io/badge/CISA-Submission%20Pending-yellow)

**9-layer convergent binary analysis of ELF and PE executables — local, air-gapped, MIT.**

> *"Your pipeline secures what you build. Gullwing verifies what you received."*

**Active repository:** [Chikimonki/Gullwing-Protocol](https://github.com/Chikimonki/Gullwing-Protocol) (9-layer)
**Frozen CISA archive:** [forgottennord-ship-it/GullWing](https://github.com/forgottennord-ship-it/GullWing) (8-layer, submitted — not patched)

---

## Trust packet

| Document | Answers |
| :--- | :--- |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability; scope; supported versions |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Adversary model; non-goals; the tool's own attack surface |
| [BENCHMARKS.md](BENCHMARKS.md) | Measured timings, machine manifest, method, variance |
| [ROADMAP.md](ROADMAP.md) | Now / next / later — and what is not planned |
| [CHANGELOG.md](CHANGELOG.md) | What changed, when, with verification |
| [src/LIMITATIONS.md](src/LIMITATIONS.md) | Known limitations — **this file wins over this README** |
| [src/VALIDATIONS.md](src/VALIDATIONS.md) | What has been positively verified |

### Claim labels

Every capability claim carries one of:

- **[M] Measured** — a number from a run on a named machine and date; the log is in [BENCHMARKS.md](BENCHMARKS.md)
- **[R] Reproducible-in-CI** — a test that runs and passes; the test is in [src/VALIDATIONS.md](src/VALIDATIONS.md) or the test file
- **[C] Concept** — design intent; not yet built or not yet measured

---

## What it is

Gullwing reads ELF and PE binaries through **multiple independent format readers**, compares their byte-range claims, and surfaces disagreement. Nine analytical layers converge on a risk verdict. No cloud, no API keys, runs on your infrastructure.

Four components in the suite:

| Component | Role | Where |
| :--- | :--- | :--- |
| **Cormorant** | 9-layer convergent analysis, polyglot detection, evidence generation | this repository |
| **Witchcraft Solver** | Symbolic execution, concrete exploitation witnesses | external — [endrazine/wsolver](https://github.com/endrazine/wsolver) |
| **Party Vault** | LEI identification (ISO 17442), Ed25519 attestation | [Chikimonki/partyvault](https://github.com/Chikimonki/partyvault) |
| **Kestrel** | Recognition cache, hybrid storage, policy layer | [Chikimonki/gullwing-kestrel-v2.0](https://github.com/Chikimonki/gullwing-kestrel-v2.0) |

---

## Quick start

**Prerequisites:** WSL2 (Ubuntu) or native Linux · LuaJIT 2.1 · Zig 0.13 (pinned — see L-005) · optional: `strace`, `readelf`, and the [Witchcraft Compiler Collection](https://github.com/endrazine/wcc) for the `/wcc` endpoints.

```bash
git clone https://github.com/Chikimonki/Gullwing-Protocol.git
cd Gullwing-Protocol
make
ln -sf "$PWD/src/bin/gullwing-imperator.lua" ~/.local/bin/gullwing

gullwing --help
gullwing reflect /usr/bin/ls
```

Serve the API and UI:

```bash
gullwing serve              # API :9393, UI :8080, opens the browser
gullwing serve --no-browser
```

---

## The 9-layer convergent model

Agreement between independent readers is reassuring; disagreement between them is the signal. No single layer is trusted. A verdict is a weighted combination where conflicting structural claims escalate risk, while uncorroborated ML anomalies remain informational.

```text
                     Target Binary
                           │
    ┌──────────────────────┼──────────────────────┐
    ▼                      ▼                      ▼
[1. IDENTITY]        [2. STRUCTURE]        [3. SEMANTICS]
(Path, Size, SHA256)  (Headers, Sections)  (Libraries, Symbols)
    │                      │                      │
    ├──────────────────────┼──────────────────────┤
    ▼                      ▼                      ▼
[4. ENTROPY]       [5. MACHINE LEARNING]   [9. POLYGLOT ANALYSIS]
(Global/Windowed)  (Anomaly Detection)     (Multi-Reader Overlap)
    │                      │                      │
    ├──────────────────────┼──────────────────────┤
    ▼                      ▼                      │
[6. RUNTIME] ────────► [7. MEMORY] ────────► [8. MEMORY DIFF] ◄─────┘
(Syscall Profile)    (Page Mappings)       (Disk vs Memory Δ)
    │                      │                      │
    └──────────┬───────────┴──────────────────────┘
               ▼
          [CONVERGENCE]
    (Risk & Novelty Verdict)
```

---

## Key capabilities

- **9-Layer Convergent Analysis** [R; M: 180–215 ms warm, 147 KB ELF — BENCHMARKS §1] — identity, structure, semantics, entropy, ML, runtime, memory, memory differential, readings
- **Two-Reading Binary Analysis** [R] — independent readers (ELF, PE, ZIP, PDF, GGUF) emit byte-range claims; overlap between readers is the signal
- **CycloneDX 1.6 SBOM** [R; M: 1051 components / 790 dependency edges on `/usr/bin` — BENCHMARKS §3]
- **Local LLM analysis** [R] — `/llm` route (Ollama, `qwen3.5:9b`, thinking disabled); CLEAR binaries are not reported malicious
- **MCP server** [R] — `/mcp` manifest (`gullwing_reflect`, `gullwing_status`)
- **Agent interface** [R] — `gullwing reflect --json`; semantic extraction test passes (`test_qwen_json.py`)
- **WCC binary unlinking** [R] — `/wcc`, `/wcc/deep`: libify an ELF via Witchcraft and list its exports
- **Ed25519 attestation** [R] — verified in PartyVault (independent check with Python `cryptography`)
- **Continuous monitoring** [C] — watch + delta; the "~2 s" figure has not been measured
- **STIX 2.1 export** [C] — not tested in the current tree
- **Fleet communication** [C] — Headscale-based; untested
- **Cross-architecture emulation** [C] — QEMU; untested

---

## Performance

Measured 2026-12-21 · Intel i5-8265U, 16 GB, WSL2. Manifest and method: [BENCHMARKS.md](BENCHMARKS.md).

| Target | Size | Time |
| :--- | ---: | ---: |
| `/usr/bin/gnuls` — warm (2nd/3rd run) | 147 KB | **180–215 ms** |
| `/usr/bin/gnuls` — cold (1st run) | 147 KB | ~680 ms |
| `src/testfiles/ls-chimera` | 11 MB | ~1000 ms |

Cache state changes the same binary by up to 3.7× — the warm range is the honest claim. The readings layer (the two-reading comparator) is 30–90 ms warm.

**ML classifier:** 95.6% baseline accuracy — permutation-importance validation on `/usr/bin` + `/usr/lib/x86_64-linux-gnu` + a Python 3.11 tree. Validation accuracy on the training corpus, not a held-out test — see L-002 / L-005.

---

## Verified output

**Polyglot detection — coherent vs contested:**

```bash
$ gullwing readings src/testfiles/ls-zip
polyglot=true  readers=[elf,zip]  overlap_bytes=0  conflicts=0

$ gullwing readings src/testfiles/ls-chimera
polyglot=true  readers=[elf,zip]  overlap_bytes=57  conflicts=1
  0x00AD30D7-0x00AD310F  overlap   [elf,zip]
```

`ls-zip` → **NOTABLE** (readers agree on layout). `ls-chimera` → **SUSPICIOUS** (ELF section-header table and ZIP central directory claim the same 57 bytes). `/usr/bin/ls` → **CLEAR**.

**Toolchain discrimination — metadata-honest, four toolchains:**

```bash
$ gullwing reflect /usr/bin/gnuls --json | jq '.semantics.strings'
{"has_gcc": false, "has_go": false, "has_rust": false, "has_zig": false}
$ gullwing reflect /usr/bin/ls --json | jq '.semantics.strings'
{"has_gcc": false, "has_go": false, "has_rust": true, "has_zig": false}
$ gullwing reflect src/testfiles/hello-go --json | jq '.semantics.strings'
{"has_gcc": false, "has_go": true, "has_rust": false, "has_zig": false}
```

`gnuls` (stripped GNU coreutils — `.comment` removed) reports nothing, correctly. `ls` (uutils Rust) reports `has_rust`. `hello-go` reports `has_go`. No cross-contamination — V-002.

---

## Commands

| Command | Purpose |
| :--- | :--- |
| `gullwing reflect TARGET [--json] [--static-only] [--deep-memory]` | 9-layer convergent analysis |
| `gullwing readings TARGET` | Two-reading polyglot detection |
| `gullwing delta OLD.json NEW.json` | Supply-chain differential |
| `gullwing compare A.json B.json` | Cross-vendor equivalence |
| `gullwing sbom DIR [--recursive] [--out PATH]` | CycloneDX 1.6 SBOM |
| `gullwing modelbom MODEL [--out PATH]` | Model-BOM with explainability |
| `gullwing attest sign\|verify\|publish` | Ed25519 evidence signing |
| `gullwing watch DIR [THRESHOLD]` | Continuous monitoring |
| `gullwing train \| validate \| classify` | ML lifecycle |
| `gullwing serve [--no-browser]` | API :9393 + UI :8080 |

`gullwing reflect --json` emits pure JSON to stdout. Every command supports `--help`.

---

## Architecture & tech stack

| Component | Technology | License |
| :--- | :--- | :--- |
| Core engine | Zig 0.13 → `libmoabi.so` | MIT |
| Orchestration | LuaJIT FFI | MIT |
| ML classifier | Weighted k-NN (Welford normalization) | — |
| Binary manipulation | WCC — Witchcraft Compiler Collection | own terms (see `src/LICENSE`) |
| LLM | Ollama + qwen3.5:9b | MIT |
| Attestation | OpenSSL Ed25519 | Apache 2.0 |

Not every component is MIT — WCC retains its own licence terms. The MIT licence covers new code.

---

## Limitations

**Read [src/LIMITATIONS.md](src/LIMITATIONS.md) before quoting any number.** Open items:

| ID | Summary |
| :--- | :--- |
| L-002 | ML class labels collapse on homogeneous training sets |
| L-003 | Corpus v1 is one ecosystem (Python 3.11) |
| L-004 | ZIP EOCD scan can false-positive on embedded PK in PE strings |
| L-013 | `delta` flags legitimate version upgrades as CRITICAL |
| L-014 | `sbom` returns zero components for a symlink path |

Fixed and verified: L-001, L-008, L-009, L-010, L-011, L-012 · Mitigated: L-005 · Accepted: L-006, L-015 · Validations: V-001, V-002, V-003

---

## Regulatory scope

Gullwing produces **CycloneDX 1.6 SBOMs** and **STIX 2.1 exports** that support vulnerability-management and incident-response workflows, including the evidence needed for **EU CRA Article 14** reporting.

It does not make a product CRA-compliant, and it does not replace or replicate CISA's no-cost services. The CISA submission (8-layer, frozen) is at [forgottennord-ship-it/GullWing](https://github.com/forgottennord-ship-it/GullWing); no response has been received.

The Ed25519 attestation is standard RFC 8032 — not an eIDAS Qualified Signature. A qualified signature requires a QTSP certificate (see PartyVault `LIMITATIONS.md` L-002).

---

## Paper & demos

- **Two-Reading Binary Analysis** — [docs/Two-Reading-Binary-Analysis-by-P.pdf](docs/Two-Reading-Binary-Analysis-by-P.pdf) — 55 PE+ZIP polyglots across 53,509 files from a stock Python 3.11 tree, invisible to format-specific tools. ArXiv submission pending.
- **Whitepaper** — [docs/GULLWING-WHITEPAPER-v4.5.md](docs/GULLWING-WHITEPAPER-v4.5.md)
- Demo video — [youtu.be/bFVrP7GcWYM](https://youtu.be/bFVrP7GcWYM)
- Channel — [@Peter-i8b9b](https://www.youtube.com/@Peter-i8b9b)

---

## Contributing

New format readers (Go `pclntab`, PyInstaller PKG, .NET CLI, GnuCOBOL `libcob`), corpus expansion (L-003), fixture pairs (positive + negative, SHA-pinned). Open an issue before starting a reader.

---

## License

MIT for new code. WCC components retain the Witchcraft Creative Commons terms — see [src/LICENSE](src/LICENSE).

> **Pan Enterprises — Liverpool** · Demo `bFVrP7GcWYM` · Submitted: CISA, ENISA, NCSC
