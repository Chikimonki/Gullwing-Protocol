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

## L-005: Two-reading polyglot discrimination verified on ELF+ZIP fixtures

**Verified:** 2026-11-28

**Paper reference.** The theoretical basis and corpus-scale results are in
`docs/Two-Reading-Binary-Analysis-by-P.pdf` (Cooney, 2026): a two-reading
comparator built on a reader abstraction that emits byte-range claims,
applied to 53,509 files from a stock Python 3.11 installation, finding
55 PE+ZIP polyglots — none of which `file(1)`, `unzip`, or Python's
`zipfile` reports as multi-typed. That paper establishes the *concept* and
the *corpus result*. This entry documents the *implementation* of that
concept inside the current 9-layer Gullwing tree, and the reproducible
test that proves it works.

**Result.** `moabi-reflect` on two 11 MB ELF+ZIP fixtures:

| Fixture | Readers | Overlap | Conflicts | Risk | Novelty |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ls-zip` (coherent polyglot) | elf, zip | 0 bytes | 0 | NOTABLE (2) | EXTREME (63.49×) |
| `ls-chimera` (contested polyglot) | elf, zip | 57 bytes | 1 | SUSPICIOUS (3) | EXTREME (63.49×) |

The 57-byte overlap in `ls-chimera` occurs at `0x00AD30D7–0x00AD310F`,
matching the paper's reported central-directory/section-header overlap
class (L-003). The clean `ls-zip` is classified NOTABLE because the two
readers agree on layout; the chimera is escalated to SUSPICIOUS because
the readers claim the same bytes for different structures. Convergence
escalates on *byte-level conflict*, not on format-blind signals — which
is the behavioural proof that L-001's recalibration is active.

**What this proves.** The 9th layer (readings + comparator + convergence)
is not a concept. It has:
- a working code path (`moabi-readings.lua`, `readers/{elf,pe,zip,pdf,gguf}.lua`)
- a reproducible test (`src/testfiles/ls-zip`, `src/testfiles/ls-chimera`)
- a verifiable output (the table above, reproducible via `gullwing readings`)
- a theoretical foundation (the paper) and a corpus-scale precedent (55/802)

**Open follow-ups.**
- ML class assignment (`DLLs`, 59.77% confidence) reflects homogeneous
  training corpus — see L-002.
- Identity layer at ~1.1 s on an 11 MB file is dominated by SHA-256;
  investigate whether this is a multi-pass read or a Lua-vs-Zig hash path.
- Runtime layer reports "ok" but "trace unavailable" — should report
  "degraded" when trace data is absent.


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