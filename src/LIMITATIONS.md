# Gullwing — Limitations and Known Boundaries

> **This file wins.** Any claim in `README.md` that conflicts with an
> entry here is wrong. Read this before quoting any number or
> capability from the repository.

- **Version reviewed:** 9-layer working tree, commit `4a3ca4e`+
- **Last reviewed:** 2026-12-11
- **Scope:** reader layer, convergence, ML, SBOM, delta, toolchain
  detection, repository history

Entries are marked **Open** (known gap), **Mitigated** (workaround
documented), **Resolved** (fixed and verified), or **Accepted**
(known behaviour, not a defect). Every "Open" entry names a
reproducible observation. Where a claim has not been verified, it
says so.

---

## L-001: Legitimate compressed formats misclassified as HOSTILE — FIXED

**Originally observed:** 2026-10-15

`moabi-reflect` on a valid JPEG, MP4, and PDF returned
`Risk: HOSTILE (score 5)` with signals `non-ELF object` (weight 2)
and `ML novelty corroborated by 2 signals` (weight 3).

**Diagnosis.** Two convergence signals are format-blind: `non-ELF
object` fires on every non-ELF file (classification, not risk);
`extreme entropy` fires on every compressed container by design.
The ML corroboration logic counted both as independent evidence,
escalating to HOSTILE.

**Fix (commit `af2d848`, 2026-12-09).**

1. `non-ELF object` demoted from weight 2 to weight 0 — moved to
   informational `signals` list.
2. `non-ELF` removed entirely from ML corroboration.
3. `extreme entropy` excluded from ML corroboration **for non-ELF
   files only**. For ELF binaries, entropy still corroborates.
4. Reader coverage extended: elf, pe, zip, pdf, gguf.

**Verification (2026-12-09).**

| Target | Before | After |
| :--- | :--- | :--- |
| `/mnt/d/1.jpg` | HOSTILE (5) | CLEAR (0) |
| `src/testfiles/ls-zip` | NOTABLE (2) | NOTABLE (2) — unchanged |
| `/usr/bin/gnuls` | CLEAR (0) | CLEAR (0) — unchanged |
| `src/testfiles/ls-chimera` | SUSPICIOUS (3) | SUSPICIOUS (3) — unchanged |

**Status:** Fixed and verified 2026-12-09.

---

## L-002: ML anomaly threshold collapses on homogeneous training sets

Training on a directory of structurally similar files produces
leave-one-out distances near zero, and therefore an anomaly
threshold near zero. Any novel file then exceeds the threshold by
orders of magnitude and is reported as anomalously far regardless
of class. Class assignment remains correct because it uses the
nearest-neighbour labels, not the threshold.

**Fix:** train on a diverse corpus (system binaries, libraries,
small utilities, kernels). Verify the threshold lands in a range
where known-good files are below and known-bad above. Until then,
treat ML anomaly as informational only — already the behaviour
enforced by the convergence layer.

**Status:** Open (training data).


## L-002 addendum (2026-12-12): retrain inconsistency on OOD binaries

After restoring moabi-ffi2.lua (L-009) and retraining on a diverse
corpus (95.6% baseline), out-of-distribution binaries still classify
inconsistently:

| Binary | In corpus? | Result |
| :--- | :--- | :--- |
| /usr/bin/gnuls | yes | system-bin, 100% (correct — in training) |
| /opt/zig-0.13/zig | no | system-bin, 53.3% (honest uncertainty) |
| src/testfiles/hello-go | no | system-libs, 100% (overconfident wrong) |

k-NN returns 100% whenever the nearest neighbour is close, with no
notion of "far from anything I've seen." An MLP with softmax output
produces calibrated probabilities. That is the next upgrade.

---

## L-003: Corpus scope

Corpus v1 was drawn from `/mnt/d/Python311` (a Python 3.11 tree).
All 55 polyglots identified are of a single construction:
PE + ZIP via setuptools console-script launchers. Wider corpora
are required to establish the distribution of polyglot
constructions across software ecosystems. Corpus v1 is a pilot,
not a survey.

**Status:** Open (scope).

---

## L-004: ZIP EOCD scan false-positives on non-ZIP PE files

The ZIP reader scans the final 64 KiB for a `PK\x05\x06` signature
followed by a comment-length field consistent with EOF. On PE files
containing `PK` byte sequences in embedded strings (e.g. cmake.exe,
where `PKG_CONFIG_*` names appear), the scan can match a false
EOCD. The subsequent central-directory claim lands on or near the
PE section-header table, producing a spurious overlap.

Observed on: `cmake.exe` (Python 3.11 tree). Python's `zipfile`
correctly rejects the same file.

**Fix:** validate the local file header signature at the claimed
`cd_offset` before emitting a central_directory claim. A stricter
reader would parse each CD entry and reject the whole claim if any
entry is malformed, and verify that central-directory entries
resolve to local headers without trailing garbage.

**Status:** Open.

---

## L-005: The ML layer is a capability probe, not an analytical contribution

The ML layer is present, trained, and integrated into the
convergence model as a first-class participant. In the current
corpus, however, its output does not contribute to the paper's
primary finding.

**Observed behaviour:**

- All 55 PE+ZIP polyglots fired `ML novelty uncorroborated` at
  weight 0 (informational only). Convergence correctly refrained
  from escalating.
- The 4 NOTABLE files in the Gullwing corpus fired an ML signal
  corroborated by extreme entropy — but the files were packed
  (UPX) or self-extracting installers, not polyglots.

**Diagnosis:** the ML model, as trained, has no reliable signal
for the polyglot question. This is a training-data gap, not a
modelling failure. The architecture supports ML as a first-class
evidence source; the current instantiation exposes the gap between
architectural readiness and training-data readiness.

**Status:** Architectural finding. The ML layer is labelled
informational (weight 0 on uncorroborated signals, +1 only when
independently corroborated). When a diverse, labelled, held-out
corpus exists, the ML layer becomes an analytical contribution.
Until then, its contribution is architectural.

---

## L-006: Packed/compressed executables trigger ML+entropy NOTABLE — ACCEPTED

UPX-packed binaries and self-extracting installers exceed the ML
anomaly threshold and are weakly corroborated by high entropy,
landing at NOTABLE (+1). Four files in corpus v1 fell into this
class. The signal is **correct** — packed binaries are anomalous
relative to unpacked ones — but unrelated to the polyglot question.
The convergence layer correctly refrains from escalating to
HOSTILE because only one independent signal corroborates.

**Status:** Accepted behaviour. No fix needed. A packer-detection
reader could suppress the combination when the file is known-packed,
but accepting the signal as informative is more honest.

---

## L-007 → V-001

Moved to `VALIDATIONS.md` as **V-001: Metadata-honest toolchain
detection**. It is a validated behaviour, not a limitation.

---

## L-008: SBOM dependency graph was sparse — FIXED

**Observed:** `gullwing sbom /usr/bin` reported
`Dependency relationships: 6` across 790 ELF components. Root
cause: `component_for` read `semantics.libraries` from
`moabi-features`, which (a) does not populate `result.libs` from
DT_NEEDED and (b) only checks 11 *optional* libraries. A binary
needing only `libc.so.6` + `libm.so.6` yields `libraries = {}`.

**Fix (commit `af2d848`).** Parse DT_NEEDED directly via
`readelf -d` per ELF. The linker writes DT_NEEDED; it is the
authoritative source, no inference needed.

**Verification (2026-12-09).**

| Target | Before | After |
| :--- | :--- | :--- |
| `gullwing sbom /usr/bin` | 6 edges | **786 edges** across 790 ELF components |
| `gullwing sbom /usr/bin/curl` | 1 dep | 3 deps (libcurl, libz, libc) |

786 of 790 ELF binaries report at least one DT_NEEDED edge. The 4
without are statically linked or have no dynamic section.

**Independence note:** DT_NEEDED has a single source of truth (the
linker), so a single-reading approach is correct here. The
two-reading principle applies to container ambiguity, not to
linker bookkeeping.

**Status:** Fixed and verified 2026-12-09.

---

## L-009: `moabi-features` does not populate ELF section/import/export counts

**Observed:** `gullwing reflect /usr/bin/gnuls` reports
`Sections: 0, Imports: 0, Exports: 0` despite the binary being a
normal dynamically-linked ELF64 DYN executable. The readings layer
simultaneously reports `shdr_table` regions at
11350176–11350823, proving sections exist.

**Implication:** the structure block's `section_count`,
`import_count`, `export_count` fields are unreliable for ELF. Any
consumer relying on these fields (SBOM format detection, ML
features `section_count`, `import_count`, `export_count`) sees zero.
The SBOM dependency fix bypasses this by reading DT_NEEDED directly,
but the underlying extractor bug remains.

**Proposed fix:** instrument `MF.extract` to log which ELF parse
branch it takes; verify `section_count` is being written from the
ELF header parse. Compare against what `MF.extract` sees at the
magic byte check.

**Status:** Open.

## L-009 addendum (2026-12-12): root cause identified

The zero section/import/export values are caused by the recovery
quarantine of `moabi-ffi2.lua` on 2026-11-28. `moabi-features.lua`
requires this module for `extract_elf_features` and
`extract_dependency_features`; without it, the extractor falls
through to the initialised zeros at line 50.

`moabi-ffi2.lua` was present in the CISA-submitted archive
(`GullWing-CISA-submitted/src/moabi-ffi2.lua`, 25,037 bytes) — it
was not an opencode artifact. The `2` suffix caused it to be
classified as a duplicate during quarantine; the diagnosis was
incorrect for this file.

**Fix:** restore `moabi-ffi2.lua` from
`/mnt/d/dsh-work/opencode-artifacts/` (or the CISA archive). No
code change required.

---

## L-010: novelty_ratio inconsistency — RESOLVED

**Originally observed:** 2026-11-29. `ls-chimera` reported
`novelty_ratio: 63.49` and `1.0556` on different runs.

**Investigation:** 10 consecutive runs on 2026-12-09, identical
input (SHA `9042cd6d…`), identical model (SHA `ad894f0d…`):

    1.05564801 × 10

Byte-identical to 8 decimal places. Zero variance.

**Diagnosis:** the 63.49 was a pre-fix artifact. Before commit
`af2d848` (which added `M.set_readings`), the readings layer was
not wired into `converge()`. The ML anomaly was computed against a
partial evidence chain, producing an inflated ratio. With the
readings layer present:

    novelty_ratio = avg_dist / threshold
                  = 4.7513 / 4.5008
                  = 1.0556

Arithmetically correct and reproducible.

**Status:** Resolved. Formula verified against 10 runs. Paper may
quote `1.0556` or `~1.06×` with confidence.

---

## L-011: `has_go` toolchain detection missing — FIXED

**Originally observed:** 2026-12-10. `gullwing reflect` on a Go
1.27.5 binary returned `{'has_gcc': False, 'has_rust': False,
'has_zig': False}`. No `has_go` field existed. `moabi-features.lua`
checked only gcc, rust, zig.

**Fix (commit `085b8d3`).** Added:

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
Ubuntu strips `.comment` from coreutils. See V-002 in
`VALIDATIONS.md`.

**Status:** Fixed and verified 2026-12-10. Covers C, Rust, Zig,
and Go — four toolchains, source-blind.

---

## L-012: `has_zig` substring concern — RESOLVED

**Originally raised:** 2026-12-09, hypothesised that
`data:find("zig", 1, true)` might match "zigzag"/"buzzing".

**Tested:** 2026-12-10, on Zig 0.13.0 (158 MB) and Zig 0.14.1
(25 MB). Both correctly report `has_zig: True`. Sampled matches are
all genuine Zig compiler markers (`zig_error_{}`,
`__zig_is_named_enum_value_{}`, `zig_atomicrmw_{s}`). No incidental
substring matches observed.

**Status:** Resolved — no fix needed. The concern was theoretical.

---

## L-013: delta flags legitimate version upgrades as CRITICAL supply-chain changes

**Observed:** 2026-12-10

Comparing Zig 0.13.0 (`/opt/zig-0.13/zig`) against Zig 0.14.1
(`/usr/lib/zig0.14/bin/zig`) — two official releases of the same
tool — `gullwing delta` returns:

    [VERDICT]  SUPPLY CHAIN CHANGE — CRITICAL
    Weight: 8.5  |  Changes: 5  |  Critical: 1

The changes detected are real (ELF type EXEC→DYN, memory regions
9→14, executable regions 2→3) and are consistent with a normal
version build. The verdict is wrong.

**Second reproducer (2026-12-22):** `wld -l` libify of `/tmp/hello` → `/tmp/hello.so`.
Same file, one structural transform, byte-identical apart from wld's edits.
`gullwing delta` returns CRITICAL (weight 5.0): ELF type EXEC → DYN (2.0)
+ ML class system-libs → system-bin (3.0). Both changes are expected
consequences of the transform. Cleanest possible demonstration that the
verdict model conflates *legitimate transformation* with *suspicious change*.

**Root cause:** delta weights every detected change as risk and has
no concept of "expected version difference." In particular, ML
class change `DLLs → Scripts` carries weight 3.0 — the highest
single signal in the table. Both labels are out-of-distribution
artifacts (see L-002; both binaries are Zig compilers, neither is a
DLL or a Script). Delta treats the difference between two wrong
labels as critical evidence. This contradicts `converge()`, which
weights uncorroborated ML at 0.

**Impact:** A compliance officer running delta between vendor
versions v1.0 and v1.1 gets "CRITICAL SUPPLY CHAIN CHANGE". They
either escalate a false alarm or stop using the tool.

**Proposed fix:** introduce a third verdict tier —
IDENTICAL / DIFFERENT_VERSION / SUSPICIOUS_CHANGE. Weight ML
changes at 0, consistent with convergence. Reserve CRITICAL for
changes not explained by a version bump (altered DT_NEEDED on a
same-size binary, new network syscalls in a previously air-gapped
tool).

**Fix (2026-12-23, `moabi-delta.lua` v1.1):** rules are tagged
`build` (structural variance — counts, entropy, memory-region counts,
PIE flag), `capability` (new libraries/symbols, new syscalls, RWX,
ELF toggle) or `info` (ML — weight 0, consistent with `converge()`).
Verdict tiers: IDENTICAL / NO STRUCTURAL CHANGE / INFORMATIONAL
DIFFERENCE / DIFFERENT VERSION (build-shape only) / SUPPLY CHAIN
CHANGE — SUSPICIOUS (capability change, weight < 3.0) / SUPPLY
CHAIN CHANGE — CRITICAL (capability change, weight >= 3.0).

**Verification (2026-12-23).**

| Pair | Before | After |
| :--- | :--- | :--- |
| Zig 0.13 → Zig 0.14 | CRITICAL (weight 8.5) | DIFFERENT VERSION — expected build variance (5.5) |
| `hello` → `hello.so` (wld -l) | CRITICAL (weight 5.0) | DIFFERENT VERSION — expected build variance (2.0) |
| `gnuls` → `wget` (libssl/libcrypto toggled) | — | SUPPLY CHAIN CHANGE — CRITICAL |
| self-delta | IDENTICAL | IDENTICAL |

**Status:** Fixed and verified 2026-12-23.

**Status:** Open (false positive on known-good input).

---

## L-014: SBOM scanner returns zero components for symlink paths

**Observed:** 2026-12-10

`gullwing sbom /opt/zig-0.13/zig` → 1 component (real file).
`gullwing sbom /usr/bin/zig` → 0 components (symlink to
`../lib/zig0.14/bin/zig`).

**Root cause:** `moabi-sbom.lua` invokes
`find <path> -maxdepth 1 -type f`. `find` does not follow symlinks
by default, and `-type f` is false for a symlink. A symlink target
is never examined.

**Impact:** Single-file SBOM requests on symlinks silently produce
empty output. Many `/usr/bin` entries are symlinks. Directory scans
(`gullwing sbom /usr/bin`) find real files and are unaffected, so
the bug is only visible on single-symlink invocations.

**Proposed fix:** resolve symlinks before scanning (`realpath
<path>`), or add `-L` to the `find` invocation for single-file
targets.

**Fix (2026-12-23):** `realpath` resolves the target before `find`.
Verified: `gullwing sbom /usr/bin/zig` → 1 component / 7 deps (was 0).

**Status:** Fixed and verified 2026-12-23..

---

## L-015: wcch header output is empty for libified binaries

**Observed:** 2026-12-22

`wld -l` libifies an executable but does not add entries to `.dynsym`
— the application symbols stay in `.symtab`. `wcch` reads `.dynsym`,
so header output for a libified binary is empty: `header_preview: ""`
on `/wcc`.

**Impact:** Cosmetic. Function listings use `nm` (regular `.symtab`)
and work — `/wcc` on `/tmp/hello` reports `exported_functions: 1`,
`function_list: ["main"]`. `build_flags` from `wldd` is unaffected.

**Status:** Accepted — WCC behaviour, not a Gullwing bug. No fix.

---

## L-016: LuaJIT `semantics.libraries` omits `ld-linux-x86-64.so.2`

**Observed:** 2026-12-23

`readelf -d /usr/bin/ls` shows **6** DT_NEEDED entries — `libsystemd.so.0`,
`libselinux.so.1`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, and
`ld-linux-x86-64.so.2`. The LuaJIT `semantics.libraries` map reports 5 of
them — `ld-linux-x86-64.so.2` is missing.

**Diagnosis:** the Zig feature extractor (`moabi-ffi2`'s
`extract_dependency_features` → `d.libs`) does not include
`ld-linux-x86-64.so.2`. The `sbom` path has this entry because
`moabi-sbom.lua` reads `readelf -d` directly (L-008); the `reflect` path
does not.

**Confirmation:** the Rust rebuild (goblin) reports all 6 — verified by
differential (goblin's `elf.libraries` is the DT_NEEDED list; the
value is a genuine NEEDED entry, not the PT_INTERP interpreter —
`elf.interpreter` is the full path `/lib64/ld-linux-x86-64.so.2`,
separate field).

**Proposed fix:** make `library_map` in `moabi-reflect.lua` read
`readelf -d` directly — same `dt_needed` helper as `moabi-sbom.lua`
(L-008) — instead of `result.libs` from the Zig path.

**Status:** Open.

---

## How to cite this file

If citing Gullwing in a paper, audit report, or regulatory
submission, cite **this file** alongside any capability claim from
the README. The two are intended to be read together. A capability
stated in the README without a corresponding validated behaviour in
`VALIDATIONS.md` or a fixed-and-verified entry here should be
treated as aspirational.

*Last reviewed: 2026-12-11. Next review: after L-013 (delta tiers)
and L-009 (section counts) are addressed.*
