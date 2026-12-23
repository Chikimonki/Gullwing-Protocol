# Benchmarks — Gullwing Protocol

> All numbers in this file are **measured**, on one machine, one session
> (2026-12-21). No projected or extrapolated figures. The companion
> `src/LIMITATIONS.md` lists what has *not* been verified. Where a number
> varies with cache state, the range is given, not a single value.

## Machine manifest

| | |
| :--- | :--- |
| Kernel | `6.18.33.2-microsoft-standard-WSL2` |
| CPU | `Intel(R) Core(TM) i5-8265U CPU @ 1.60GHz` |
| RAM | 13 GiB visible to WSL2 (16 GB host) |
| LuaJIT | `2.1.1761786044` |
| Zig | `0.13.0` |
| OS | WSL2 Ubuntu |

This is a 2016 ultrabook running CPU-only (no CUDA GPU, no usable
Vulkan offload for the model). Numbers on other hardware will differ.
That is not a caveat — it is the point: the suite runs on modest
hardware.

## Method

- **Timing** — from the `[TIMING]` block of `gullwing reflect`.
  Three consecutive runs of the same file are reported to show
  cache-state variance. No layering of multiple timings into one
  average; the spread is the result.
- **SBOM** — `gullwing sbom /usr/bin --out /tmp/bench.sbom.json`,
  component and dependency counts read from the JSON.
- **ML** — `luajit src/moabi-ml.lua validate ../reports/system.model`.
- **Recognition cache** — `luajit test_cache_real.lua` in
  `gullwing-kestrel-v2.0`.

All commands are in the Reproducing section at the end.

## 1. Full 9-layer analysis — `/usr/bin/gnuls` (147 KB ELF64)

Three consecutive runs of the same file. **Not an average** — the
spread is the result.

| Run | identity | readings | ml | runtime | memory | TOTAL |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 (cold) | 10.19 | 177.04 | 240.09 | 214.32 | 37.72 | **679.36** |
| 2 (warm) | 10.18 | 41.38 | 58.90 | 68.56 | 35.80 | **214.81** |
| 3 (warm) | 8.93 | 32.32 | 51.69 | 59.08 | 30.28 | **182.30** |

**Range: 182–679 ms.** The first run after model unload is 3.7×
slower than warm. The cold penalty is in **readings** (177 vs 41/32
ms), **ml** (240 vs 59/52 ms), and **runtime** (214 vs 69/59 ms) —
module loading and model-cache warmup. `identity` and `memory` are
stable across runs.

The honest claim: **warm ~180–215 ms; cold ~680 ms** on a 147 KB ELF.
Earlier sessions measured 300–560 ms for the same binary class —
different cache/load states, all within the observed envelope.

> The README currently states "300–560 ms". That is neither warm
> nor cold — it is a middle value from an earlier session. Correct
> to: warm 180–215 ms, cold up to 680 ms.

## 2. Polyglot fixture — `src/testfiles/ls-chimera` (11 MB ELF+ZIP)

| Layer | Time |
| :--- | ---: |
| identity | 699.47 ms |
| readings | 86.78 ms |
| ml | 47.17 ms |
| runtime | 55.47 ms |
| memory | 106.56 ms |
| **TOTAL** | **995.45 ms** |

`identity` dominates an 11 MB file — SHA-256 + feature extraction over
the full 11 MB (~16 MB/s). The readings layer (the two-reading
comparator) is 87 ms — it does not need to read the whole file.

Evidence: 57-byte overlap at `0x00AD30D7–0x00AD310F` classified
SUSPICIOUS (score 3). See `src/testfiles/ls-chimera` and
`src/VALIDATIONS.md`.

## 3. SBOM — `gullwing sbom /usr/bin`

| | |
| :--- | ---: |
| Components | 1051 |
| — ELF | 794 |
| — PE | 0 |
| — Other | 257 |
| Dependency relationships | 790 |

4 ELF binaries have no DT_NEEDED (statically linked — expected). All
790 dependency edges are read from DT_NEEDED directly (the linker
writes them; no inference). See `src/LIMITATIONS.md` L-008.

**System-drift note:** the same command on 2026-12-09 reported 1040
components (790 ELF, 786 edges). The 11-component difference is
package installs between the two dates (zstd, python3-pip). **SBOM
counts are not comparable across machines or dates** — they reflect
the system at scan time.

## 4. ML classifier

| Metric | Value |
| :--- | ---: |
| Baseline accuracy (permutation-importance validation) | **95.6%** |
| Training corpus | `/usr/bin` + `/usr/lib/x86_64-linux-gnu` + Python tree |
| Model | weighted k-NN, Welford normalisation |
| Model SHA-256 | `3727e7e7…` (see `/status`) |

Accuracy history: 91.4% (one Python tree, structural features broken)
→ 93.6% (diverse corpus) → **95.6%** (structural features restored —
`moabi-ffi2.lua` — see `src/LIMITATIONS.md` L-009).

> This is **validation accuracy on the training corpus** (leave-one-
> out), not a held-out test set. A genuine held-out evaluation is a
> stated gap — see `src/LIMITATIONS.md` L-005 / L-002.

## 5. Kestrel recognition cache

`test_cache_real.lua` — same binaries analysed cold and then re-queried
against the cache:

| Metric | Value |
| :--- | ---: |
| Cache size | 4 binaries |
| Total analysis time (cold) | 128.23 ms |
| Total cloak time (cache hit) | 0.366 ms |
| Average analysis | 32.06 ms |
| Average cloak | 0.0915 ms |
| **Speedup for known binaries** | **350.4×** |

**This number is not stable.** It is `avg_analysis / avg_cloak` and
varies with which binaries happen to be cached, their individual
analysis times, and system load. Observed range across sessions on
this machine: **77–420×** (77.6×, 260.9×, 350.4×, 418.8× in four
different sessions).

> The Kestrel README cites "51.6×" and "77.6×" — those were earlier
> single-run readings. The honest claim is the range.

### Cache-hit speedup is not a kernel-speed claim

A cache hit means: known binary → known hash → skip the analysis.
That is **expected behaviour**, not evidence of a fast kernel. The
kernel-level measurements are separate (Zig AVX2 matmul 2.7–2.97×
over scalar; hot-tier 565 MB/s vs cold-tier 162 MB/s — those are the
claims that need pinned baselines in the Kestrel repo's own
`BENCHMARKS.md`).

## What these numbers do **not** claim

- **Not a comparison against other tools.** This is a self-measurement;
  no benchmark against Syft, binwalk, radare2, or similar.
- **Not a guarantee on other hardware.** The machine manifest is the
  context — figures are for this box.
- **Not "general performance".** The timings are for the named
  fixtures. Different binaries have different timings (see §1 vs §2 —
  147 KB vs 11 MB).
- **Not a held-out ML accuracy.** §4 is validation accuracy on the
  training corpus.
- **Not a stable cache-speedup number.** §5 is a range, deliberately.
- **Not a CVE/correlation result.** There is no CVE database in the
  pipeline yet — see the ROADMAP.

## Reproducing

```bash
cd /mnt/d/dsh-work/moabi

# 1. Full 9-layer timing, three runs
gullwing reflect /usr/bin/gnuls | grep -A12 "\[TIMING\]"
gullwing reflect /usr/bin/gnuls | grep -A12 "\[TIMING\]"
gullwing reflect /usr/bin/gnuls | grep -A12 "\[TIMING\]"

# 2. Polyglot fixture
gullwing reflect src/testfiles/ls-chimera | grep -A12 "\[TIMING\]"

# 3. SBOM
gullwing sbom /usr/bin --out /tmp/bench.sbom.json
python3 -c "import json; d=json.load(open('/tmp/bench.sbom.json')); \
  print('components:', len(d['components']), 'deps:', len(d['dependencies']))"

# 4. ML accuracy
cd src && luajit moabi-ml.lua validate ../reports/system.model; cd ..

# 5. Kestrel recognition cache
cd /mnt/d/dsh-work/kestrel/02-router
luajit ../test_cache_real.lua | tail -8

---

Measure the machine manifest yourself (uname -a, lscpu,
luajit -v, zig version). Numbers on a different machine are a
different result — that is what reproducibility means here: the
commands, not the numbers, are what is being claimed.

Corrections to README claims (as of 2026-12-21)
Two figures in the READMEs predate this benchmark session and should
be updated:

Where	Current	Correct
Gullwing README — 9-layer timing	"300–560 ms"	"warm 180–215 ms, cold ~680 ms" (three-run envelope §1)
Kestrel README — recognition cache	"51.6×" / "77.6×"	"77–420× observed range; 350.4× this session" (§5)
Both corrections are about accuracy, not about lowering claims —
"300–560 ms" was neither the warm nor the cold number, and
"51.6×" was a single-reading value that does not reflect the spread.

Status
Measured — this session (2026-12-21): §1 (3-run envelope),
§2, §3, §4, §5.

Measured — earlier sessions, listed as history: accuracy
trajectory (91.4 → 93.6 → 95.6), the 418.8× / 260.9× cache readings,
the 562.78 ms gnuls run.

Not measured: cross-tool comparison; held-out ML evaluation;
CVE correlation.

---
