# Security Policy

## Reporting a vulnerability

**Preferred — GitHub private vulnerability reporting:**
https://github.com/Chikimonki/Gullwing-Protocol/security/advisories/new

**Fallback — email:** forgottennord@gmail.com

Do **not** open a public issue for a security problem. Please report
responsibly. The advisory thread stays private until disclosure is
coordinated.

## What to include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix, if any
- Affected version / commit / command

## What to expect

- **Acknowledgment:** within 24 hours
- **Initial assessment:** within 72 hours
- **Fix or mitigation plan:** within 7 days where practical
- **Public disclosure:** within 30 days, after a fix or agreed date

No bug bounty — this is an unfunded solo project. These are targets,
not a commercial SLA.

## Supported versions

| Version | Supported |
| :--- | :--- |
| `main` (9-layer working tree) | ✅ Yes |
| `v1.0.0-cra` tag (CISA archive, frozen) | ❌ No — historical reference, not patched |

## Scope

**In scope:** the analysis engine (`src/`), the CLI (`gullwing`), the
HTTP API (`moabi-serve.lua`), the SBOM generator, the agent/LLM routes.

**Out of scope:** vulnerabilities in the binaries Gullwing *analyses*;
the frozen CISA archive; findings that require a malicious local
operator already able to modify the tool or its inputs.

## Known limitations are not vulnerabilities

Gullwing documents what it cannot do in `src/LIMITATIONS.md`. An
observation that matches a documented limitation is already known.
Read that first.

## Security best practices for operators

- Always verify SHA-256 hashes of inputs and evidence files
- Run Gullwing in air-gapped mode for critical systems (default)
- Keep the ML model (`reports/system.model`) updated; `/health` verifies its SHA-256
- Review quarantine logs regularly
- Do not expose the local API (`127.0.0.1:9393`) to a network interface

Reports made in good faith under this policy will not be pursued.
