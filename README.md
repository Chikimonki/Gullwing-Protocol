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
  <strong>A complete binary inspection department in a box: detect, audit, comply, and explain —<br>fully open-source, fully air-gapped, running on your infrastructure.</strong>
</p>

<p align="center">
  <em>"The Cormorant dives. The Gullwing watches. The Kestrel carries. The Solver proves."</em>
</p>

# Gullwing Protocol

A locally-runnable binary analysis platform. Detects structural ambiguity in
binary files — files that are coherent under more than one format reader
simultaneously — alongside conventional binary intelligence: identity,
structure, entropy, runtime behaviour, and compliance evidence.

No cloud. No API keys. No per-seat licensing. Runs on hardware you control.

---

## The finding

A scan of a stock Python 3.11 installation (53,509 files) found **55 files that
are simultaneously a valid Windows executable (PE) and a valid ZIP archive**.
Every one is a setuptools console-script launcher, produced by ordinary
`pip install`. Standard classification tools report one reading and miss the
other:

| Tool | Reports |
|---|---|
| `file(1)` | PE32+ executable |
| `unzip -l` | valid archive, 1 entry |
| Python `zipfile` | valid archive, 1 entry |
| **this comparator** | `readers=[pe,zip]`, 57 bytes of overlap |

A second corpus of 1,261 files from this repository's own tree yielded **zero**
polyglots. The phenomenon is toolchain-specific, not universal.

Paper: *Two-Reading Binary Analysis: Semantic Opacity and Container Polyglots*
(P. A. Cooney, 2026). Preprint on arXiv. PDF in `docs/`.

---

## The comparator

The comparator is the part of this repo that does the finding above. It takes
a file, runs every structural reader over it, and reports which byte ranges
each reader claims — and where they conflict.

```bash
luajit src/moabi-readings.lua FILE
```

Example:

```bash
$ luajit src/moabi-readings.lua src/testfiles/ls-chimera
polyglot=true  readers=[elf,zip]  overlap_bytes=57  conflicts=1  total=11352374
  0x00000000-0x0000000F  single    [elf]
  0x00000040-0x00000387  single    [elf]
  ...
  0x00AD30D7-0x00AD310F  overlap   [elf,zip]
  ...
```

Two artefacts ship with the repo as controls:

- `src/testfiles/ls-zip` — `/bin/ls` with a ZIP appended. Disjoint polyglot:
  `polyglot=true, overlap_bytes=0`.
- `src/testfiles/ls-chimera` — `/bin/ls` with a ZIP overlaid on the ELF
  section-header table. Overlap polyglot: `overlap_bytes=57, conflicts=1`.

### Supported readers

| Reader | Format | Claims |
|---|---|---|
| `elf.lua` | ELF64 | `e_ident`, `phdr_table`, `shdr_table`, `section_content` |
| `pe.lua` | PE32/PE32+ | `dos_stub`, `nt_headers`, `section_table`, `section_content` |
| `zip.lua` | ZIP | `eocd`, `central_directory` (anchored at EOF) |
| `pdf.lua` | PDF | `pdf_header`, `pdf_trailer`, `pdf_startxref`, `pdf_xref`, `pdf_stream` |
| `gguf.lua` | GGUF | `gguf_header`, `gguf_metadata`, `gguf_tensor_info`, `gguf_tensor_data` |

### Adding a reader

A reader is a table with a `name` and a `claims(bytes, len)` function that
returns a list of `{kind, start, stop, note}` tuples. `src/readers/zip.lua` is
the simplest complete example.

```lua
local R = { name = "myformat" }
function R.claims(bytes, len)
    len = len or ffi.sizeof(bytes)
    local out = {}
    if not (bytes[0]==0x4D and bytes[1]==0x59) then return out end
    out[#out+1] = { kind="myformat_header", start=0, stop=15 }
    return out
end
return R
```

Add the name to `READER_NAMES` in `src/moabi-readings.lua`. Nothing else
changes.

### Corpus aggregation

```bash
python3 tools/corpus_table.py reports/ --out corpus.csv
python3 tools/corpus_table.py reports/ --all --out corpus-all.csv
```

Reads every `*.evidence.json` in the directory and produces a CSV with one row
per file: readers matched, polyglot flag, overlap bytes, risk tier.

---

## The platform

The comparator is one layer of a larger pipeline. The full `moabi-reflect`
pipeline runs nine layers and fuses them into a risk verdict.

```
[1 IDENTITY]     hash, size, executable bit
[2 STRUCTURE]    ELF/PE headers, sections, imports, exports
[3 READINGS]     two-reading comparator (this paper)
[4 SEMANTICS]    libraries, symbols, toolchain strings
[5 ENTROPY]      Shannon entropy, byte statistics
[6 ML]           k-NN classifier, Welford normalisation
[7 RUNTIME]      syscall profile via strace
[8 MEMORY]       /proc/maps, RWX detection, entropy per exec region
[9 DIFFERENTIAL] disk vs live memory entropy divergence
      ↓
[CONVERGENCE]    signal fusion, risk + novelty tiers
```

**No single layer is trusted.** Corroboration amplifies. Contradiction is the
strongest signal. Every layer is sourced and timed, and the evidence grammar
records which layer said what.

```bash
luajit src/moabi-reflect.lua FILE --json
```

Writes a JSON evidence bundle to `reports/` and prints a human-readable
report.

---

## Quick start

```bash
git clone https://github.com/Chikimonki/Gullwing-Protocol.git
cd Gullwing-Protocol

# Comparator only (no build, no deps beyond LuaJIT)
luajit src/moabi-readings.lua /usr/bin/ls

# Full pipeline
luajit src/moabi-reflect.lua /usr/bin/ls --static-only

# Or via the dispatcher
luajit src/bin/gullwing-imperator readings /usr/bin/ls
luajit src/bin/gullwing-imperator reflect /usr/bin/ls
```

**Dependencies:** LuaJIT (FFI required), Python 3 (corpus tooling). The Zig
binaries in `bin/` are prebuilt; rebuilding requires a Zig toolchain.

---

## What works

- Two-reading detection across five formats, validated on two corpora
- Nine-layer convergent analysis of ELF and PE files
- JSON evidence output with per-layer timing and source attribution
- CycloneDX 1.6 SBOM generation, STIX 2.1 export
- Ed25519 attestation of evidence bundles
- Filesystem-level quarantine of detected binaries
- Directory watch mode with delta comparison
- Corpus aggregation to CSV

## What doesn't

- **Filesystem quarantine, not kernel isolation.** Detects and chmods; does not
  contain a running process.
- **ML is a capability probe, not a detector.** In the current corpus its
  signals are informational and correctly not escalated. See L-005.
- **Not all formats recognised.** A file matching no reader returns
  `reader_count=0` and a weak "unrecognised structure" signal. That is honest,
  not a detection.
- **Large files need memory.** The pipeline loads the whole file; files above
  ~2 GB fail on LuaJIT's string ceiling. Memory-mapped loading is future work.
- **Packed binaries trip the entropy signal.** Correct behaviour (they are
  anomalous relative to unpacked ones) but unrelated to the polyglot question.
  See L-006.
- **Windows-native is not supported.** Runs under WSL2.
- **Fleet mode needs Headscale.** Single-machine by default.

Full limitations: `src/LIMITATIONS.md`.

---

## Repo layout

```
src/
├── compare.lua              the comparator
├── moabi-readings.lua       readings layer + CLI
├── readers/                 format readers (elf, pe, zip, pdf, gguf)
├── moabi-reflect.lua        nine-layer pipeline
├── moabi-evidence.lua       evidence grammar, convergence, JSON
├── moabi-*.lua              individual layer implementations
├── moabi-*.zig              compute kernels (entropy, hashing, parsing)
├── bin/gullwing-imperator   subcommand dispatcher
├── testfiles/               control artefacts (ls-zip, ls-chimera)
└── LIMITATIONS.md           known limitations L-001 … L-006

tools/
├── corpus_table.py          evidence JSON → CSV
└── build_chimera.py         construct the overlap control

docs/
├── Two-Reading-Binary-Analysis-by-P.pdf    paper
├── GULLWING-WHITEPAPER-v4.5.md             platform whitepaper
└── internal/ROADMAPv1.1.md                 planned work
```

---

## Regulatory alignment

Gullwing generates and organises technical evidence for the EU Cyber
Resilience Act (CRA), DORA, NIS2, and UN R155/R156. It assists compliance; the
legal obligation remains with the regulated organisation. It is not legal
advice and does not replace a conformity assessment.

Submitted to CISA's no-cost cybersecurity tools and services catalog.

---

## Citation

If you use the comparator or the corpus findings:

```bibtex
@misc{cooney2026tworeading,
  title  = {Two-Reading Binary Analysis: Semantic Opacity and Container Polyglots},
  author = {Cooney, Peter A.},
  year   = {2026},
  note   = {Preprint, arXiv}
}
```

---

## License

MIT.

---

*The Cormorant dives. The Gullwing watches. The Kestrel carries.*
```

**What changed and why:**

The marketing claims are gone: no "complete security department in a box", no "Aunt Maggie can use it", no "CISA adjudication in progress", no "14 sector demonstrations" front and centre. The finding leads, because the finding is the thing that's actually novel and verifiable. The comparator gets its own section with a runnable example, because that's what a reader arriving from the paper will look for. The limitations are up front rather than buried, because a reviewer will check them and a user deserves to know.

The 9-layer model is stated honestly, with the readings layer inserted at 3 where it actually sits in the pipeline. The quick start commands are the ones that actually work.

Save it, then:

```bash
cd /mnt/d/moabi
git add README.md
git commit -m "Rewrite README: lead with the finding, document the comparator"
git push origin main
```
See [LIMITATIONS.md](LIMITATIONS.md) for full details.
