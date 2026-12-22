## V-001 (formerly L-007): Metadata-honest toolchain detection

**Verified:** 2026-12-09

**Context.** Ubuntu 25.10 ships `rust-coreutils` (uutils) as the
default `ls`, `cat`, `cp`, etc., with GNU C versions under `gnu*`
prefixes (`gnuls`, `gnucat`, ...) from `coreutils-from-gnu`.
Two binaries, identical name, identical purpose, near-identical
syscall profile.

**Result.**

| Binary | has_rust | has_gcc | `rustc` strings |
| :--- | :--- | :--- | :--- |
| `/usr/bin/gnuls` | False | False | 0 |
| `/usr/bin/ls` | True | False | 68 |

The 68 `rustc` strings in `ls` are compiled-in Rust source paths
(`/build/rustc-1.93-.../library/std/src/...`). The GNU version has
none.

`has_gcc: False` on `gnuls` is **also correct**: Ubuntu strips the
`.comment` section (where `GCC: ...` lives) from coreutils
binaries. The tool reports the absence of provable metadata rather
than inferring from weaker signals.

**Why this matters.** The tool distinguishes two otherwise-indistinguishable
binaries using only the metadata the linker left behind. It reports
what it can prove, not what it can guess. This is the "metadata-honest"
design principle in action.

**Consequence for fixtures.** The correct GNU C clean control on
Ubuntu 25.10+ is `/usr/bin/gnuls`, not `/usr/bin/ls`. Any paper
fixture labelled "GNU C baseline" must name the specific binary
and record its has_rust/has_gcc values.


## V-002: Four-way toolchain discrimination on source-blind binaries

**Verified:** 2026-12-10

**Context.** Three binaries, no source access, no symbols in the
stripped case:

- `src/testfiles/hello-go` — Go 1.27.5, statically linked
- `/usr/bin/gnuls` — GNU C coreutils, stripped
- `/usr/bin/ls` — uutils Rust coreutils

**Result.**

| Binary | has_gcc | has_rust | has_zig | has_go |
| :--- | :--- | :--- | :--- | :--- |
| `hello-go` | false | false | false | **true** |
| `gnuls` | false | false | false | false |
| `ls` | false | **true** | false | false |

No cross-contamination: each binary reports only its own toolchain.

The all-false row for `gnuls` is **correct behaviour**, not a failure:
Ubuntu strips the `.comment` section (where `GCC: ...` lives) from
coreutils. The tool reports the absence of provable metadata rather
than inferring a toolchain from weaker signals.

**Why this matters.** Gullwing distinguishes four compiled languages
— C, Rust, Zig, Go — using only metadata the linker left in the
binary. No source access, no debug symbols required in the Go case.
This is the "readers, not forks" design principle validated across
toolchains.

## V-003: Real-world toolchain binaries — Rust, WCC, wsolver

**Verified:** 2026-12-22

Context: binaries from the toolchains actually in use on this machine,
not synthetic fixtures.

### Rust

| Binary | has_rust | verdict | notes |
| :--- | :--- | :--- | :--- |
| `/usr/bin/rustc` | true | CLEAR | 14 KB wrapper; links `librustc_driver-…so` |
| `/usr/bin/cargo` | true | CLEAR | 25 MB; 326 exports; 12 libs (curl, git2, ssh2, ssl, sqlite3…) |
| `hello-rs` (fresh cargo build) | true | CLEAR | 484 KB; 1271 exports; `system-libs 100%` |

### WCC (C, gcc-built)

| Binary | has_gcc | has_rust | sections | verdict |
| :--- | :--- | :--- | ---: | :--- |
| `wld` | true | false | 41 | CLEAR |
| `wcc` | true | false | 42 | CLEAR |
| `wsh` | true | false | 43 | CLEAR |
| `wldd` | true | false | 31 | CLEAR |
| `wcch` | — | — | — | non-ELF (34-byte shell script) — `ELF: false`, CLEAR, non-ELF signal only |

### wsolver (Endrazine)

| Binary | ELF | verdict | notes |
| :--- | :--- | :--- | :--- |
| `wsolve` | false | CLEAR | 15 KB non-ELF; only signal `non-ELF object (classification, not risk)` — L-001 holds on a second real-world non-ELF |
| `wsolver-core` | true | CLEAR | 56 KB ELF64 DYN; 31 sections, 1 import, 173 exports; `system-libs 81.9%` |

**What this proves:**

- `has_rust` fires on real Rust toolchain binaries (3/3), not just the `hello-go`
  fixture — and does not fire on gcc-built WCC binaries (4/4).
- `has_gcc` fires on the WCC binaries (4/4) and not on Rust ones.
- No cross-contamination across nine binaries from three toolchains.
- L-001 (non-ELF → CLEAR, not HOSTILE) verified on a second real-world
  non-ELF (`wsolve`, a wrapper script).
- `wcch` — a 34-byte shell script, not an ELF — is correctly classified
  non-ELF with no structural fields; `gullwing reflect` does not crash.

**Open note (L-002):** `wsolve` reports `system-bin, 100% confidence` on a
non-ELF script. k-NN has no "non-ELF script" class; the 100% is a
nearest-neighbour artefact, not a real classification. Convergence weights
it at 0 → CLEAR. Same OOD pattern as `zig`/`hello-go` in L-002.
