Here's the consolidated list. Everything we deferred, grouped by type, with enough context that future-you knows what each one means.

## v1.1 — Readers

- **`pdf.lua` reader.** Anchor is `%PDF-` anywhere in the first 1024 bytes, not offset 0. The natural third reader and the partner for Albertini's `mitra`-family polyglots.
- **`mp4.lua` reader.** `ftyp` at offset 4. Would convert the `R.mp4` corpus case from HOSTILE-adjacent to `readers=[mp4]`, CLEAR.
- **`jpg.lua` reader.** `FF D8 FF` at offset 0. Same benefit for the dragon.jpg corpus case.
- **`png.lua` reader.** `89 50 4E 47` at offset 0.
- **`zip.lua` local-file-header claims.** Claim the byte range of each LFH plus its file data. Enables detection of payloads nested *inside* ZIP entries — the natural extension to ZIP as an outer container.
- **Payload-class readers.** WAV `data` chunk, PNG IDAT, JPEG comment segments, MP4 `mdat`, PDF stream objects. These are for anchor × payload collisions (ELF hiding inside a WAV's data chunk), which is the steganography/exfiltration case. Write only when a specific collision hypothesis demands it.

## v1.1 — Comparator and claim model

- **Validated overlap instead of claimed overlap.** Parse each entry within a claimed range and reject the whole claim if any entry is malformed. This is the range-vs-semantic distinction from §5.1. It would correctly report `overlap_bytes=0` on the control chimera, because strict ZIP parsers reject it, and `overlap_bytes=57` on the 55 corpus polyglots, which pass `zipfile`.
- **Dual-ISA instruction-level decoder.** Point an x86 length decoder and an ARM64 fixed-4-byte decoder at the same byte region. Both succeed → collision candidate. This is Phase C of the original path and needs Zig.
- **n-gram scoring as post-filter on candidate list.** Not as a pre-filter. Rank validated collision candidates by "does this look like an idiomatic function prologue in either ISA." Demoted from the earlier framing after the analysis of why pre-filtering would discard exactly the interesting cases.

## v1.1 — Convergence and calibration

- **Recalibrate the `zip`-only branch.** The 44 `.npz` files still distribute across NOTABLE/SUSPICIOUS/HOSTILE because L-001's recalibration didn't cover the `reader_count == 1` non-executable branch. Uniform NOTABLE would be correct.
- **Retrain ML on a diverse, held-out corpus.** System binaries in `/usr/bin` for training, `/mnt/d/Python311` for test — or a proper 80/20 split within one distribution. Fixes L-002's train/test leakage. A diverse training set also makes the threshold land in a sensible range.
- **Add `--no-ml` flag** to `moabi-reflect` so corpus runs can be explicitly ML-blind without editing defaults.
- **Fix the empty-signals JSON serialization.** `"signals": {}` should be `"signals": []` when empty. Two-line fix in `moabi-evidence.lua`'s `jval` or a special case in `to_json`.
- **Signal independence check.** When counting corroborating signals for ML escalation, exclude signals that arise from the same underlying property. The L-001 finding was that `non-ELF` and `extreme entropy` are correlated, not independent.
- **Fix pluralization bug.** "1 signals" in convergence output.

## v1.1 — Integration and packaging

- **MCP server wrapper.** `mcptk` (LuaJIT, no dependencies) or `mcp.zig`. One tool: `scan_binary(path)` returning the readings report as JSON. Day's work once the layer is stable, which it now is.
- **`identify` and `navigate` investigation verbs.** REA-style but minimal. `identify(path)` runs all readers and returns the region report. `navigate(path, region)` invokes Ghidra headless, Hopper CLI, or `wcc` on a specific region and returns the output.
- **SHA-256 in-process via `moabi-hashdeep.zig` FFI.** Replaces the `sha256sum` shell-out. Cuts the identity layer from ~590ms to ~30ms on WSL. Meaningful for large corpus runs.
- **Consolidate the trees.** Five or more copies of Gullwing on `/mnt/d`: `moabi`, `moabi-2`, `moabi-regressed-backup`, `Gullwing-CRA-Suite`, `The-Gullwing-Protocol`, `The-ullwing-Protocol` (typo), `Gullwing/Gullwing-Protocol`, `sovereign-stack/src/gullwing`. Pick one canonical, delete or archive the rest.
- **Fix duplicate line in `moabi-reflect.lua`.** `--containment` is parsed twice and `containment` is never read. Delete or wire to real behaviour.
- **Zig toolchain pin and port.** Multiple repos were built against `0.16.0-nightly` builds that have since been removed. Pin to a current stable and port. Do this repo by repo, smallest first.

## v1.1 — Documentation

- **README cleanup across all five repos.** One-sentence purpose at the very top of each, above marketing copy. Party Vault, Quantum Digital Twin, Vivisect, Vivisect-v2, Gullwing. Half-day's work.
- **`wcc-experiments/` directory consolidation.** The comparator files have moved to `src/compare.lua` and `src/readers/`. The old `wcc-experiments/` in `moabi-2` has stale copies. Keep one, archive the other.
- **Naming disambiguation for Vivisect.** There's an existing Python Vivisect framework (Invisigoth et al.). If you cite your Vivisect in any shared context, disambiguate.

## v1.1 — Corpus and paper follow-on

- **Longitudinal corpus.** Re-run the same scan at intervals (monthly, quarterly). If the number of polyglots grows, that's a measurement. If it stays at 55, the phenomenon is stable and the toolchain is the cause. Either result is a finding.
- **Broader corpus.** System binaries (`/usr/bin`, `/usr/local/bin`), distribution package caches, downloaded samples. Establishes whether the 55 PE+ZIP polyglots are one construction among many or the dominant one.
- **Payload-overlap artifact.** ZIP local file header placed inside an ELF's `.text` section (not the shdr table). Demonstrates the section-content extension catching a payload-in-section case. Optional third artifact.
- **Paper follow-ons.** If the corpus widens meaningfully, a second paper ("The distribution of container polyglots across software ecosystems") becomes possible. Also: formal-methods extension of §5.6 using Sail to specify container readers and prove properties about validated overlap. Both are far-future, not v1.1.

## v1.1 — Other projects

- **Baccus** — separate project, so noted for the record only.
- **Gullwing as Whitepaper Part II** — a practitioner-facing version of the polyglot work (vs. the academic paper), for the GitHub audience. Same content, different register.

---

That's the list. Ten categories, forty-odd items. Nothing in it is urgent; a few are minutes, a few are weeks. The ones I'd personally prioritise, if you asked:

1. **SHA-256 FFI** — it's the biggest single performance win and enables everything else.
2. **`--no-ml` flag** — closes the L-002 honesty loop for future corpus runs.
3. **Zip-branch recalibration** — finishes what L-001 started.
4. **README cleanup** — highest ratio of improvement to effort across the portfolio.
5. **MCP wrapper** — the front door for the audience you're targeting.
