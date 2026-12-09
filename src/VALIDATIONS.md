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