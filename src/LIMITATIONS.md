## L-001: Legitimate compressed formats misclassified as HOSTILE

**Observed:** 2026-10-15

**Symptom.** Running `moabi-reflect` on a valid MP4, PDF, and JPEG
produces `Risk: HOSTILE (score 5)` for all three, with signals:

  - non-ELF object
  - ML novelty corroborated by 2 signals (non-ELF, extreme entropy)

**Evidence.** See `reports/R.mp4.evidence.json`,
`reports/A.pdf.evidence.json`, and
`reports/lucid-origin_..._dragon_..._jpg.evidence.json`.

**Diagnosis.** Two convergence signals are format-blind:

  1. `non-ELF object` fires on every file that is not an ELF. It is
     a classification, not a risk observation. On a typical disk it
     fires on ~99% of files.

  2. `extreme entropy` fires on every compressed container, because
     compression raises Shannon entropy by design. For an ELF it
     means "possibly packed". For a JPEG it means "a JPEG".

The two signals are correlated (both arise from the same underlying
property — "this is a compressed non-ELF format"), but the ML
corroboration logic counts them as independent and escalates to
HOSTILE.

**Proposed fix.**

  1. Recalibrate `non-ELF object` from weight 2 to weight 0
     (informational). Move the signal text into `signals` without
     adding to `risk_score`.

  2. Do not emit either signal when `readings.reader_count == 0`.
     Absence of any recognised structure is the real risk, not the
     presence of an unrecognised one.

  3. In the ML corroboration loop, exclude signals whose source is
     `structure.is_elf == false` or `entropy.global > threshold`.
     These are correlated with the ML anomaly, not independent
     evidence for it.

  4. Add reader coverage incrementally as collision hypotheses
     demand (PDF next, then the payload-class readers).

**Status.** Open. Recalibration is a two-file change
(`moabi-evidence.lua`, convergence block).


## L-002: ML anomaly threshold collapses on homogeneous training sets

Training on a directory of structurally similar files (e.g. a Python
distribution's DLLs) produces LOO distances near zero, and therefore
an anomaly threshold near zero. Any novel file then exceeds the
threshold by orders of magnitude and is reported as anomalously far
regardless of class. Class assignment remains correct because it uses
the nearest-neighbour labels, not the threshold.

Fix: train on a diverse corpus (system binaries, libraries, small
utilities, kernels). Verify the threshold lands in a range where
known-good files are below and known-bad above. Until then, treat ML
anomaly as informational only (already the behaviour enforced by the
convergence layer).

The four NOTABLE classifications in the Gullwing corpus were all packed or compressed executables (two UPX-packed binaries, one self-extracting installer, one LFS duplicate of the same installer). The ML anomaly signal and the entropy corroborator both fired correctly, and the convergence layer correctly refrained from escalation. This is the expected behaviour for packed binaries and it is orthogonal to the polyglot finding — but it illustrates that the convergence model, once calibrated, produces semantically meaningful classifications for non-polyglot cases too.


## L-003: Corpus scope

Corpus v1 was drawn from /mnt/d/Python311 (a Python 3.11 tree).
All 55 polyglots identified are of a single construction:
PE + ZIP via setuptools console-script launchers. Wider corpora
(system binaries, distributions, downloaded samples) will be
required to establish the distribution of polyglot constructions
across software ecosystems. Corpus v1 is a pilot, not a survey.


## L-004: ZIP EOCD scan false-positives on non-ZIP PE files

The ZIP reader scans the final 64 KiB for a `PK\x05\x06` signature
followed by a comment-length field consistent with EOF. On PE files
that contain `PK` byte sequences in embedded strings (e.g. cmake.exe,
where PKG_CONFIG_* environment names appear), the scan can match a
false EOCD. The subsequent central-directory claim then lands on or
near the PE section-header table, producing a spurious overlap.

Observed on: cmake.exe (Python 3.11 tree). Python's zipfile correctly
rejects the same file.

Fix: validate the local file header signature at the claimed
cd_offset before emitting a central_directory claim. A stricter
reader would parse each CD entry and reject the whole claim if any
entry is malformed.


## L-005: The ML layer is a capability probe, not an analytical contribution

The ML layer is present, trained, and integrated into the convergence
model as a first-class participant. In the current corpus, however,
its output does not contribute to the paper's primary finding.

Observed behaviour:

  - All 55 PE+ZIP polyglots in the Python corpus fired
    `ML novelty uncorroborated` at weight 0 (informational only).
    The convergence model correctly refrained from escalating on
    that basis.
  - The 4 NOTABLE files in the Gullwing corpus fired an ML signal
    corroborated by extreme entropy — but the files were packed
    (UPX) or self-extracting installers, not polyglots. That is
    correct behaviour for packed binaries, and orthogonal to the
    polyglot question (see L-006).

Diagnosis: the ML model, as trained, has no reliable signal for
the polyglot question. This is not a modelling failure; it is a
training-data failure. The architecture supports ML as a
first-class evidence source, and the current instantiation exposes
the gap between architectural readiness and training-data readiness.
Closing that gap is the next infrastructure problem the field
needs, and it is beyond the scope of this paper.

Status: architectural finding, not blocking. The ML layer is
labelled throughout as informational (weight 0 on uncorroborated
signals, +1 only when independently corroborated). Treat the ML
layer as evidence that the architecture holds, not as an analytical
claim. When a diverse, labelled, held-out corpus exists for binary
structure, the ML layer becomes an analytical contribution. Until
then, its contribution is architectural.


## L-006: Packed/compressed executables trigger ML+entropy NOTABLE

UPX-packed binaries and self-extracting installers exceed the ML
anomaly threshold and are weakly corroborated by high entropy,
landing at NOTABLE (+1). Four files in the Gullwing-tree corpus
v1 fell into this class. The signal is *correct* — packed binaries
are anomalous relative to unpacked ones — but it is unrelated to
the polyglot question. The convergence layer correctly refrains
from escalating to HOSTILE because only one independent signal
corroborates the ML anomaly.

Fix: either accept as correct behaviour (recommended), or add an
explicit "packing detected" signal that suppresses the ML+entropy
combination when the file is known-packed. The former is more
honest; the latter would need a packer-detection reader.


## L-007: Toolchain detection is metadata-honest, not inference-based

**Observed:** Ubuntu 25.10 ships `rust-coreutils` (uutils) as the
default `ls`, `cat`, `cp`, etc., with GNU C versions available
under `gnu*` prefixes (`gnuls`, `gnucat`, ...) from the
`coreutils-from-gnu` package.

`gullwing reflect --json` on both:

| Binary | has_rust | has_gcc | `rustc` strings in binary |
| :--- | :--- | :--- | :--- |
| `/usr/bin/gnuls` | False | False | 0 |
| `/usr/bin/ls` | True | False | 68 |

The 68 `rustc` strings in `ls` are compiled-in Rust source paths
(`/build/rustc-1.93-.../library/std/src/...`) — direct evidence of
the Rust toolchain. `gnuls` has 0, confirming it is not Rust.

The `has_gcc: False` on `gnuls` is **also correct**: Ubuntu strips
the `.comment` section (where the `GCC: ...` version string lives)
from coreutils binaries. The tool reports the absence of
provable metadata rather than inferring from weaker signals.

**Consequence for fixtures:** the correct "GNU C clean control"
on Ubuntu 25.10+ is `/usr/bin/gnuls`, not `/usr/bin/ls`. Any
paper fixture labelled "GNU C baseline" must name the specific
binary and record its `has_gcc` / `has_rust` values.

**Validation:** the heuristic discriminates two binaries with
identical names, identical purpose, and near-identical syscall
profiles using only compiled-in strings. 0 vs 68 is unambiguous.

**Status:** Not a bug — positive validation of the heuristic.
Adds a fixture-selection convention.


## L-008: SBOM dependency graph was sparse (6 edges for 790 ELF components)

**Observed:** `gullwing sbom /usr/bin` reported
`Dependency relationships: 6` across 790 ELF components.
Root cause: `component_for` read `semantics.libraries` from
`moabi-features`, which (a) does not populate `result.libs` from
DT_NEEDED, and (b) only checks 11 *optional* libraries
(libssl, libcrypto, libcurl, ...). A binary needing only
`libc.so.6` + `libm.so.6` yields `libraries = {}`.

**Fix (implemented):** parse DT_NEEDED directly via `readelf -d`
per ELF. This is the authoritative source — the linker writes it,
no inference needed. Dependency count after fix: [fill in].

**Independence note:** this is orthogonal to the readings/polyglot
work. DT_NEEDED has a single source of truth (the linker), so a
single-reading approach is correct here. The two-reading principle
applies to container ambiguity, not to linker bookkeeping.


## L-009: moabi-features does not populate ELF section/import/export counts

**Observed:** `gullwing reflect /usr/bin/gnuls` reports
`Sections: 0, Imports: 0, Exports: 0` despite the binary being a
normal dynamically-linked ELF64 DYN executable. The readings
layer simultaneously reports `shdr_table` regions at
11350176–11350823, proving sections exist.

**Implication:** the `structure` block's `section_count`,
`import_count`, `export_count` fields are unreliable for ELF.
Any consumer relying on these fields (SBOM format detection,
ML feature `section_count`, `import_count`, `export_count`) sees
zero. The SBOM dependency graph fix bypasses this by reading
DT_NEEDED directly, but the underlying extractor bug remains.

**Proposed fix:** instrument `MF.extract` to log which ELF parse
branch it takes; verify `section_count` is being written from the
ELF header parse. If the header parse is skipped (e.g. on
`is_elf == false` due to a byte-order check), the fix is in the
ELF-header detection, not the section parser.

**Status:** Open.


## L-010: novelty_ratio inconsistent across runs on identical input

`ls-chimera` reported `novelty_ratio: 63.49` (EXTREME) on one run
and `novelty_ratio: 1.0556` (ELEVATED) on another. Same file, same
SHA (`9042cd6d...`), same model file (`ad894f0d...`), same
`avg_dist: 4.7513`, same threshold `4.5008`.

`4.7513 / 4.5008 = 1.0556` — the current value is arithmetically
correct. The earlier 63.49 was wrong by some mechanism not yet
identified. `moabi-evidence.lua` is byte-identical between trees,
so the cause is runtime state, iteration order, or a config flag
diverged between runs.

**Status:** Open. Affects every [CONVERGENCE] block quoted in the
paper, must be understood before submission.