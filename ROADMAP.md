# Roadmap — Gullwing Protocol

> Three horizons only. "Now" is the current working set. "Next" is
> committed intent, not a promise with a date. "Later" is direction
> without a schedule. Anything that is not on this page is not planned.

## Now (current working set)

- **Trust packet** — `SECURITY.md`, `THREAT_MODEL.md`, `BENCHMARKS.md`,
  this file, `CHANGELOG.md`; claim labels (Measured / Reproducible /
  Concept) across the kept READMEs; repo description + topics
- **L-013** — `gullwing delta` flags a legitimate version upgrade as
  CRITICAL (Zig 0.13 → 0.14 test). Three-tier verdict needed:
  IDENTICAL / DIFFERENT_VERSION / SUSPICIOUS_CHANGE
- **L-014** — `gullwing sbom` returns zero components for a symlink
  path (`find` does not follow symlinks; `realpath` / `find -L`)
- **`signals: {}` → `[]`** — empty Lua table encodes as `{}`; the agent
  schema expects an array. Either fix at the encoder
  (`moabi-evidence.lua`) or accept both in the agent schema
- **`handle_nl` / `handle_wcc`** — still use `os.execute` plus the old
  `/mnt/d/moabi/reports/` path; the same `io.popen`-capture pattern as
  `/llm` is needed
- **8 → 9 layer text** — `moabi-serve.lua` MCP manifest and
  `arcade.html` still say "8-layer"

## Next (committed intent)

- **L-002 / ML** — replace weighted k-NN with a small MLP (Flux, or
  exported weights) for calibrated probabilities on
  out-of-distribution binaries. k-NN returns 100% confidence when the
  nearest neighbour is close — an MLP with softmax does not
- **`L-005` — ML layer is architectural, not analytical** — requires a
  diverse, labelled, held-out corpus; the present corpus is one
  ecosystem (Python 3.11) plus system binaries
- **CVE correlation** — no CVE database in the pipeline today. Intent:
  `debsbom` on the WSL rootfs + an offline Grype DB
- **Shared evidence envelope** — one JSONL shape every tool writes
  (Gullwing, PartyVault, Kestrel, Vivisect)
- **Arcade wiring** — the "Submit" button should compile the
  submission to a real ELF, POST to `/reflect`, and record progress
  in a text file. Today it is a static page

## Later (direction, no schedule)

- **Rust orchestrator (hybrid)** — Rust owns orchestration, async,
  supervision, permission checking; the Zig/LuaJIT analysis kernels
  stay behind their C ABI. The existing stack is never modified during
  the rebuild — a quarantined copy is the frozen reference, and every
  new path is checked by side-by-side differential testing
- **Rig / Ironclaw as frameworks** — evaluate; not decided. Ironclaw
  needs Rust 1.96+ and PostgreSQL 15+ (or embedded libSQL)
- **PartyVault key rotation / revocation** — key persistence exists
  (`output/keypair.txt`, 0600); rotation and revocation do not
- **PartyVault immutable audit log** — currently an in-memory table
- **Vivisect defensive rewrite** — authorisation banner, `ETHICS.md`,
  offensive artefacts moved to a disabled-by-default folder, detection
  content paired with each artefact. Today: description and README
  banner are defensive-first; the code layout is unchanged

## Not on the roadmap

Listed here so they are not quietly assumed:

- **eIDAS Qualified Electronic Signature issuance** — requires a
  QTSP certificate from an EU supervisory body; certification, not
  code. See PartyVault `LIMITATIONS.md` L-002
- **eIDAS signature validation (PAdES/CAdES/XAdES/JAdES)** — DSS
  (Java, LGPL) validates those formats; Gullwing/PartyVault do not.
  See L-002 in PartyVault
- **"CRA compliance"** for a product — Gullwing produces CycloneDX
  SBOMs and STIX 2.1 exports that *support* compliance evidence; it
  does not make anything compliant
- **A sandbox, an antivirus, an exploit-detection engine** — out of
  scope by design. The tool analyses structure; it does not execute
  the target (the one runtime layer, `strace`, runs under a 3-second
  timeout)
- **Dual-use / offensive tooling** in this repo — that work lives in
  `vivisect` (research lane), not here

## How to read this page

- **Now** — being worked on; expect it to change
- **Next** — committed; not started or partially started
- **Later** — direction only; may be dropped without notice

A completed item leaves the page and appears in `CHANGELOG.md`. A
dropped item is removed with a line in `CHANGELOG.md` saying it was
dropped and why.
