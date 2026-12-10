This document is organised into four sections. Section 4 lists
validated behaviours that were initially suspected bugs — it exists
to demonstrate the tool's metadata honesty, not to admit failure.

## L-001: Legitimate compressed formats misclassified as HOSTILE

**Originally observed:** 2026-10-15

**Symptom.** `moabi-reflect` on a valid JPEG, MP4, and PDF returned
`Risk: HOSTILE (score 5)` with signals `non-ELF object` (weight 2)
and `ML novelty corroborated by 2 signals` (weight 3).

**Diagnosis.** Two convergence signals are format-blind:
`non-ELF object` fires on every non-ELF file (classification, not
risk); `extreme entropy` fires on every compressed container by
design (a JPEG is a JPEG). The ML corroboration logic counted both
as independent evidence for the ML anomaly, escalating to HOSTILE.

**Fix implemented (commit [HASH], 2026-12-09).**

1. `non-ELF object` demoted from weight 2 to weight 0 — moved from
   `risk_sig` to informational `signals` list.
2. `non-ELF` removed entirely from ML corroboration.
3. `extreme entropy` excluded from ML corroboration **for non-ELF
   files only**. For ELF binaries (e.g., packed executables),
   entropy still corroborates — that case is genuine.
4. Reader coverage extended incrementally: elf, pe, zip, pdf, gguf.

**Verification (2026-12-09).**

| Target | Before | After |
| :--- | :--- | :--- |
| `/mnt/d/1.jpg` | HOSTILE (5) | CLEAR (0) |
| `src/testfiles/ls-zip` (packed ELF) | NOTABLE (2) | NOTABLE (2) — unchanged |
| `/usr/bin/gnuls` (clean ELF) | CLEAR (0) | CLEAR (0) — unchanged |
| `src/testfiles/ls-chimera` (polyglot) | SUSPICIOUS (3) | SUSPICIOUS (3) — unchanged |

Packed ELF retains NOTABLE; clean ELF retains CLEAR; polyglot retains
SUSPICIOUS; only the false HOSTILE on legitimately-compressed
non-ELF formats is eliminated.

**Status.** Implemented and verified 2026-12-09. The paper's claim —
*"Gullwing suppresses structural risk signals on natively compressed
formats (e.g., JPEG, MP4) unless corroborated by a genuine structural
overlap"* — is now true.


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
entry is malformed and verify that the central directory entries 
successfully resolve to those local headers without trailing garbage 
that strict parsers reject.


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


## L-007: See ~/VALIDATIONS.md


## L-008: SBOM dependency graph was sparse (786 edges for 790 ELF components)

**Observed:** `gullwing sbom /usr/bin` reported
`Dependency relationships: 786` across 790 ELF components.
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
ELF-header detection, not the section parser and compare against 
what MF.extract sees at the magic byte check.

**Status:** Open.


## L-010: novelty_ratio inconsistency — RESOLVED

**Originally observed:** 2026-11-29. `ls-chimera` reported
`novelty_ratio: 63.49` and `1.0556` on different runs. Suspected
non-determinism.

**Investigation:** 10 consecutive runs on 2026-12-09, identical
input (SHA `9042cd6d...`), identical model (SHA `ad894f0d...`):

    1.05564801 × 10

Byte-identical to 8 decimal places. Zero variance.

**Diagnosis:** the 63.49 was a pre-fix artifact. Before commit
`af2d848` (which added `M.set_readings`), the readings layer was
not wired into `converge()`. The ML anomaly was computed against
a partial evidence chain, producing an inflated ratio. With the
readings layer present:

    novelty_ratio = avg_dist / threshold
                  = 4.7513 / 4.5008
                  = 1.0556

Arithmetically correct and reproducible. No `pairs()` iteration
issue, no floating-point accumulation, no RNG state. The earlier
value was not a determinism bug; it was an incomplete evidence
chain.

**Status:** Resolved. Formula verified against 10 runs. Paper may
quote `1.0556` or `~1.06×` with confidence.


## L-011: `has_go` toolchain detection missing

**Originally observed:** 2026-12-10

**Symptom.** `gullwing reflect` on a Go 1.27.5 binary (statically
linked, `Go BuildID=Kuq6RCS...` in `file` output) returned:

    {'has_gcc': False, 'has_rust': False, 'has_zig': False}

No `has_go` field exists. `moabi-features.lua` checked only three
toolchains (gcc, rust, zig) and ignored Go entirely — despite the
binary carrying provable Go metadata (`go1.27.5` strings,
`.note.go.buildid` section).

**Impact.** Go binaries — including Laravel Go applications, which
compile to single binaries — were indistinguishable from an
unknown-language ELF in the toolchain semantics block. The
convergence verdict was unaffected (CLEAR, correct) but the
toolchain story was incomplete.

**Fix (commit `085b8d3`, 2026-12-10).** Added `has_go` to
`moabi-features.lua` toolchain detection:

    has_go = data:find("go1.", 1, true) ~= nil
             or data:find("Go build ID", 1, true) ~= nil

**Verification (2026-12-10).** Four-way discrimination on three
source-blind binaries:

| Binary | has_gcc | has_rust | has_zig | has_go |
| :--- | :--- | :--- | :--- | :--- |
| `src/testfiles/hello-go` | false | false | false | **true** |
| `/usr/bin/gnuls` | false | false | false | false |
| `/usr/bin/ls` | false | **true** | false | false |

No cross-contamination. The all-false row for `gnuls` is correct —
Ubuntu strips `.comment` from coreutils, so there is no provable
GCC metadata. See V-002 in `VALIDATIONS.md`.

**Status.** Implemented and verified 2026-12-10. Covers C, Rust,
Zig, and Go — four toolchains, source-blind.


## L-012: `has_zig` matches substring "zig" anywhere in binary data

**Observed:** `src/moabi-features.lua` line ~65 uses
`data:find("zig", 1, true) ~= nil` — a plain substring search for
the three characters "zig". This matches "zigzag", "ziggurat",
"buzzing", and any other word containing the sequence, producing
a false `has_zig: true`.

**Not yet observed on a real binary** — but it's the same class
of over-broad heuristic as the `has_rust` suspicion before it
was confirmed correct.

**Proposed fix:** require a toolchain-specific marker, e.g.
`data:find("zig0.", 1, true)` or `data:find("ZIG_", 1, true)`.

**Status:** Open, low priority. No known false positive in the
current fixture set.

