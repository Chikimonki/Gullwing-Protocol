# Changelog — Gullwing Protocol

> Format: [Keep a Changelog](https://keepachangelog.com/).
> Versions follow Semantic Versioning where version numbers exist.
> Item IDs (L-xxx, V-xxx) refer to `src/LIMITATIONS.md` and
> `src/VALIDATIONS.md`. Every "Fixed" entry links to its verifying
> artifact.

## [Unreleased] — 2026-12-21

Trust packet for the 9-layer working tree.

### Added

- `SECURITY.md` — disclosure policy, scope, frozen-archive note,
  operator best practices (reconciled with the original minimal version)
- `THREAT_MODEL.md` — adversary model (four adversaries: malicious
  supplier, compromised build pipeline, post-verification insider,
  compliance shortcut), non-goals, the tool's own attack surface
  (`/llm` route, local API, ML evasion, readers)
- `BENCHMARKS.md` — measurements from one session on one machine
  (2026-12-21), machine manifest, method, variance range;
  corrects two figures that predate the session:
  - 9-layer timing: "300–560 ms" → warm 180–215 ms, cold ~680 ms
  - Kestrel recognition cache: "51.6×" / "77.6×" → 77–420× observed
    range; 350.4× this session
- `ROADMAP.md` — now / next / later; explicit "not on the roadmap"
  list

### Changed

- `.gitignore` — `!src/testfiles/hello-go` moved after
  `src/testfiles/*` so the negation takes effect

### Noted

- SBOM component count is not comparable across dates — 1040 on
  2026-12-09 (790 ELF, 786 edges), 1051 on 2026-12-21 (794 ELF, 790
  edges). The difference is package installs between sessions, not
  a change in the scanner.

## [4.2] — 9-layer working tree — 2026-12-14

The 9-layer tree in the active repository
(`Chikimonki/Gullwing-Protocol`). The frozen 8-layer archive is a
separate tag — see `[1.0.0-cra]` below.

### Added

- **Two-reading comparator** as the 9th layer — independent readers
  for ELF, PE, ZIP, PDF, GGUF; byte-range claims compared; overlap
  classified as `single` / `overlap`. Verified on `ls-chimera`
  (57-byte conflict at `0x00AD30D7–0x00AD310F`, SUSPICIOUS) vs
  `ls-zip` (0-byte overlap, NOTABLE). See `src/VALIDATIONS.md`.
- **Agent interface** — `gullwing reflect --json` emits pure JSON to
  stdout; `/llm` route (native Ollama `/api/chat`, `think: false`,
  rules-based prompt — a CLEAR binary is not reported as malicious);
  semantic extraction test `test_qwen_json.py` passing on
  `/mnt/d/1.jpg`.
- `VALIDATIONS.md` — V-001 (metadata-honest toolchain detection),
  V-002 (four-way toolchain discrimination — C, Rust, Go, GNU-stripped)
- `src/testfiles/hello-go` — Go 1.27.5 fixture (L-011)
- L-013, L-014 — delta false-positive on version upgrades; SBOM
  symlink returns zero components (both Open)

### Fixed

- **L-001** — non-ELF and extreme-entropy signals demoted to
  informational; no longer corroborate ML anomaly. Verified: JPEG
  → CLEAR (was HOSTILE); `ls-zip` NOTABLE, `gnuls` CLEAR,
  `ls-chimera` SUSPICIOUS unchanged.
- **L-008** — SBOM dependency edges read directly from DT_NEEDED via
  `readelf -d`. 6 edges → 786 edges across 790 ELF binaries.
- **L-009** — `moabi-ffi2.lua` restored from the CISA archive; the
  structural features were broken because the file had been
  quarantined during the opencode recovery. Effects: `Sections: 32,
  Imports: 2, Exports: 122` on `gnuls` (was 0/0/0); ML importance for
  `section_count` / `import_count` / `export_count` moved from
  `+0.0000` to `+0.0667` / `+0.0830` / `+0.0218`; baseline accuracy
  91.4% → 93.6% (diverse corpus) → **95.6%** (features restored).
- **L-010** — `novelty_ratio` determinism: 10 runs, byte-identical
  `1.05564801`. The earlier `63.49` was a pre-fix artifact (the
  readings layer was not wired into `converge()` before `af2d848`).
- **L-011** — `has_go` added to toolchain detection
  (`go1.` / `Go build ID`). Verified: `hello-go` → `has_go: true`;
  `gnuls`, `ls` → `false`.
- **L-012** — `has_zig` substring concern: tested on Zig 0.13 / 0.14;
  matches are genuine Zig compiler markers. Resolved, no fix.
- **L-013** — delta verdict tiers: IDENTICAL / DIFFERENT VERSION / SUSPICIOUS / CRITICAL; ML weighted 0; capability changes escalate
- **L-014** — sbom `realpath` resolves symlink targets (`/usr/bin/zig` → 1 component, was 0)
- **reflect `--json`** — JSON to stdout, not to `/mnt/d/moabi/reports/`
  (the path no longer exists after the recovery; the old write path
  is gone)
- **Paths** — hardcoded `/mnt/d/moabi` replaced with script-relative
  resolution (`abs_dir()`) in `moabi-reflect.lua`, `moabi-sbom.lua`,
  `moabi-model-bom.lua`
- **`gullwing-imperator.lua`** — args shifted before `require` (the
  module reads `arg[1]` at load time)
- **`moabi-delta.lua`, `gullwing-compare.lua`** — script-mode guard;
  no `os.exit` at module level

### Changed

- `LIMITATIONS.md` restructured — L-001 through L-014; the four-section
  framing removed (it did not match the layout); `V-001` moved to
  `VALIDATIONS.md`
- `LIMITATIONS.md` L-002 addendum — retrain inconsistency on
  out-of-distribution binaries (Zig 0.13 → `system-bin, 53.3%`;
  `hello-go` → `system-libs, 100%`; `gnuls` → `system-bin, 100%`)

### Removed

- `src/help` — empty file
- `src/--static-only` — malformed filename
- `src/moabi-qemu.lua.broken`
- `src/moabi-dynamic2.lua.before-fix`,
  `src/moabi-ml.lua.before-serializer-fix`,
  `src/moabi-reflect.before-clean-reset.lua`
- `src/moabi-serve.lua.backup`, `.backup2`
- `src/gullwing-arcade.lua.backup`
- backup folders `src.pre-path-fix/`, `scripts.pre-path-fix/` untracked
  (kept on disk, gitignored)

## [1.0.0-cra] — 8-layer CISA submission — 2026-07-19

Frozen archive — `forgottennord-ship-it/GullWing`. **Not patched.**
Historical reference only.

- 8-layer convergent model — identity, structure, semantics, entropy,
  ML, runtime, memory, memory-differential
- CISA evidence bundle, SBOM, STIX 2.1 export
- The submission lineage — original commit `f46cfe1`
- Canonical 8-layer specification — the CISA submission is the
  specification of record for the 8-layer version; the 9-layer
  tree above is the active one

## Note on the gap

Between `v1.0.0-cra` (frozen 8-layer) and `v4.2` (9-layer working
tree) there is no intermediate CHANGELOG entry — the intervening
history was the opencode recovery. `src/LIMITATIONS.md` L-001
through L-012 record what was found and fixed. The limitation IDs
are the changelog for that period.
