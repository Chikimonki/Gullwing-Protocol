# Threat Model — Gullwing Protocol

> Companion to `SECURITY.md` (how to report) and `src/LIMITATIONS.md`
> (what the tool cannot do). This file answers: **who is the adversary,
> what does the tool defend against, and what could the tool itself be
> abused for.**

## 1. Scope

Gullwing is a binary-analysis suite for **the receiving side** of a
software supply chain. It exists because the conventional assumption —
that a binary has one correct structural reading, and that auditing the
pipeline that built it is the same as auditing the artifact — breaks at
the artifact.

The tool is used by a regulated entity to answer: *"what is this
binary, and does it match what was claimed about it?"*

It is **not** a sandbox, an antivirus, or an exploit-detection engine.
It does not execute the target. The one runtime layer (`strace`) runs
under a 3-second timeout in the non-static path only.

## 2. Adversary model

Four adversaries matter. These sit *alongside* the ordinary software
threat model (bugs, memory corruption) — which is handled by the usual
disclosure path in `SECURITY.md`.

### 2.1 The malicious supplier

Ships an artifact — binary, installer, firmware image — that disguises
its true structure. Common methods: polyglot constructions (one file
valid under multiple formats), appended payloads inside signed
sections, packed/encrypted sections.

**What defeats this:** the two-reading comparator. If a second format
claims the same bytes for a different structure, the contested byte
range is the signal. See `src/testfiles/ls-chimera` — 57-byte conflict
at `0x00AD30D7–0x00AD310F`, classified SUSPICIOUS.

### 2.2 The compromised build pipeline

Source is clean, artifact is not — the xz-utils pattern. The build
tooling was tampered with between source review and publication.

**What defeats this:** `gullwing delta` between releases; DT_NEEDED
read directly from the linker (L-008); toolchain metadata
(`has_gcc`/`has_rust`/`has_go`/`has_zig`) that must match the claim.

**What does not:** any check that only looks at source. The source
being clean is the premise, not the answer.

### 2.3 The post-verification insider

Someone with access to the artifact after it was analysed can swap it
without changing the evidence record.

**What defeats this:** hash-pinned evidence JSON; the delta command's
SHA-256 identity; `forensics_capture.sh` hashlists; Ed25519
attestation (verified in PartyVault — see its L-003).

### 2.4 The compliance shortcut

The adversary Gullwing exists *for* in a regulatory context: a
supplier who submits an SBOM that is not true, a self-assessment
that is not evidence, a "we are compliant" claim with no artifact
behind it.

**What defeats this:** every capability claim carries a measurement
or a documented gap. `src/LIMITATIONS.md` is the mechanism.

## 3. Defensive properties

What a correct, up-to-date installation provides:

| Property | Mechanism |
| :--- | :--- |
| Structural ambiguity is visible | Two-reading comparator — overlap / conflict / single regions |
| Version change is measurable | `gullwing delta` against pinned evidence JSON |
| Dependency graph is real | DT_NEEDED from the linker, not inference |
| Toolchain provenance is checkable | `has_gcc` / `has_rust` / `has_go` / `has_zig` |
| Evidence is content-addressed | SHA-256 of every artefact in the evidence JSON |
| Verdicts are explainable | `convergence.signals` — each signal names its source |
| Network access is opt-in | Air-gapped by default (`gleif_lookup.enabled = false`) |

## 4. Non-goals — what Gullwing cannot prove

Not implementation limits — limits of what binary analysis can
establish. Detail in `src/LIMITATIONS.md`.

- **Intent.** A structurally clean binary can be malicious; a
  structurally ambiguous one can be benign. Gullwing reports structure.
- **Absence of vulnerability.** CLEAR means no structural signal fired.
  It does not mean safe.
- **Original source.** Whether the artifact was built from the claimed
  source is not something a binary analyser can prove.
- **Runtime behaviour.** `strace` observes syscall counts over 3s; it
  does not establish what the binary does under all inputs.
- **Malice behind a signal.** "ML novelty uncorroborated" is distance
  from the training corpus, not intent. The convergence layer weights
  it at 0 for exactly this reason.

## 5. The tool's own attack surface

A binary-analysis tool has a dual-use surface: the input is
attacker-controlled, and the tool is doing the parsing.

### 5.1 Untrusted input

Readers parse ELF, PE, ZIP, PDF, GGUF (`readers/*.lua`). Every parser
is a potential memory-safety or resource-exhaustion surface.

- Reader layer is pure Lua — no `ffi.cast` on unvalidated lengths.
- The Zig FFI boundary (`moabi-ffi2.lua`'s `extract_elf_features` and
  `extract_dependency_features`) is the remaining `unsafe` edge. A
  malformed ELF is expected input, not a crash.
- No input-size cap. A hostile input can slow the run, not corrupt
  the output.

### 5.2 Adversarial evasion of the ML layer

The k-NN classifier (`reports/system.model`) can be gamed — a crafted
binary can be made close to any training cluster. The convergence
layer weights uncorroborated ML at 0: an adversary can change the ML
verdict, but cannot escalate the risk score alone.

### 5.3 The `/llm` route

`moabi-serve.lua` sends the evidence JSON to local Ollama. The prompt
is hardened (rules block: authoritative fields, informational status
of ML signals). A binary whose contents are crafted to inject prompt
text is a known class of risk — the `/llm` response is advisory, not
a verdict, and must not be an input to a control-flow decision.

### 5.4 The local API server

`moabi-serve.lua` listens on `127.0.0.1:9393` with no authentication.
Anyone on the host who can reach the port can call `/reflect` on any
file the Gullwing user can read. This is a **local-only server by
design** — do not expose it to a network interface.

### 5.5 The agent loop

`test_qwen_json.py` / `run_queue.py` interact with `qwen3.5:9b` via
Ollama. The semantic check compares the model's extraction to ground
truth — a hallucinated hash fails. Fields that can be computed
deterministically (`layers_skipped`) are computed, not extracted.

## 6. Assumptions

- **The operator is trusted.** Gullwing is not defending against the
  person running it.
- **The target binary is untrusted.** The whole point.
- **The model file is intact.** `/health` verifies the SHA-256 of
  `reports/system.model` against the expected value.
- **The network is isolated.** Default state is air-gapped. Online
  lookups (GLEIF) are opt-in.
- **The tool's own state is trusted.** A tampered `LIMITATIONS.md`, a
  tampered evidence JSON, or a modified `system.model` is not defended
  against. The Ed25519 attestation path is the mechanism for proving
  the record is the one that was produced.

## 7. Relationships

| Document | Answers |
| :--- | :--- |
| `SECURITY.md` (root) | How do I report a vulnerability? |
| `THREAT_MODEL.md` (this file) | Who is the adversary? What does the tool defend against? |
| `src/LIMITATIONS.md` | What can the tool not do, with evidence? |
| `src/VALIDATIONS.md` | What has been positively verified? |
| `src/AGENTS.md` | How is the repository expected to be worked on by an agent? |
