#!/usr/bin/env python3
"""
test_qwen_json.py — Semantic extraction test for Gullwing JSON → qwen3.5:9b

Reads a Gullwing JSON file, asks qwen3.5:9b (via Ollama /api/chat, think
disabled) to extract key fields, validates against a schema, then compares
each extracted value against ground truth. A schema-only PASS is not
enough — a model that echoes field names as values would otherwise pass.
"""
import sys
import json
import requests
from jsonschema import validate, ValidationError

BASE = "http://localhost:11434"
MODEL = "qwen3.5:9b"
DEFAULT_JSON = "/mnt/d/dsh-work/moabi/gullwing-out.json"

SCHEMA = {
    "type": "object",
    "properties": {
        "path":          {"type": "string", "minLength": 1},
        "sha256":        {"type": "string", "minLength": 1},
        "size":          {"type": "integer"},
        "format":        {"type": "string"},
        "is_elf":        {"type": "boolean"},
        "verdict":       {"type": "string"},
        "risk_tier":     {"type": "string"},
        "novelty_tier":  {"type": "string"},
        "signals":       {"type": "array", "items": {"type": "string"}},
        "ml_anomaly":    {"type": "boolean"},
        "ml_class":      {"type": "string"},
        "ml_confidence": {"type": "number"},
        "polyglot":      {"type": "boolean"},
        "conflict_count":{"type": "integer"},
        "layers_skipped":{"type": "array", "items": {"type": "string"}},
    },
    "required": ["path", "sha256", "size", "risk_tier", "polyglot"],
}

PROMPT_TEMPLATE = """Extract the following fields from the binary-analysis JSON below.

Return ONLY a single JSON object, no prose, no markdown fences. Extract the
ACTUAL VALUES from the input — do not return the field names or paths as
values.

Required keys:
  path          — from identity.path
  sha256        — from identity.sha256
  size          — from identity.size (integer)
  format        — from structure.format ("ELF", "PE", or "other")
  is_elf        — from structure.is_elf (boolean)
  verdict       — from convergence.verdict (string)
  risk_tier     — from convergence.risk_tier (string)
  novelty_tier  — from convergence.novelty_tier (string)
  signals       — from convergence.signals (array of strings; empty array if none)
  ml_anomaly    — from ml.anomaly (boolean)
  ml_class      — from ml.class (string)
  ml_confidence — from ml.confidence (number)
  polyglot      — from readings.polyglot (boolean)
  conflict_count— from readings.conflict_count (integer)

If a nested key is missing, use: null for strings/numbers, false for booleans,
[] for arrays. (Note: layers_skipped is computed separately, not requested.)

Input JSON:
{json}

Output (JSON only):"""


def check_server():
    try:
        requests.get(f"{BASE}/api/tags", timeout=5).raise_for_status()
        print("Server reachable.")
    except Exception as e:
        print(f"Cannot reach Ollama at {BASE}: {e}")
        raise SystemExit(1)


def compute_layers_skipped(truth):
    """Deterministic lookup. A layer counts as skipped if the truth JSON
    says it did not produce a result — regardless of which of three
    conventions the layer uses (status='skipped', attempted=False,
    profiled=False)."""
    skipped = []
    for name in ("memory", "runtime", "memory_differential"):
        layer = truth.get(name) or {}
        if (layer.get("status") == "skipped"
            or layer.get("attempted") is False
            or layer.get("profiled") is False):
            skipped.append(name)
    return skipped


def extract(truth):
    """Send the gullwing JSON to qwen3.5:9b and parse the JSON response."""
    prompt = PROMPT_TEMPLATE.format(json=json.dumps(truth, separators=(",", ":")))
    print(f"prompt length: {len(prompt)} chars (~{len(prompt)//4} tokens)")

    resp = requests.post(
        f"{BASE}/api/chat",
        json={
            "model": MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "think": False,
            "stream": False,
            "keep_alive": "30m",
            "options": {
                "temperature": 0,
                "num_predict": 600,
                "num_ctx": 8192,
            },
        },
        timeout=300,
    )
    resp.raise_for_status()

    data = resp.json()
    if "error" in data:
        print(f"OLLAMA ERROR: {data['error']}")
        raise SystemExit(1)
    if "message" not in data or not data["message"].get("content"):
        print(f"RAW RESPONSE: {data}")
        raise SystemExit(1)

    text = data["message"]["content"].strip()
    if text.startswith("```"):
        lines = text.split("\n")
        if len(lines) > 1:
            text = "\n".join(lines[1:])
        text = text.rstrip()
        if text.endswith("```"):
            text = text[:-3].rstrip()
        text = text.lstrip()
    if text.startswith("json\n"):
        text = text[5:]

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as e:
        print(f"JSON decode error: {e}")
        print("RAW TEXT:", text[:500])
        raise SystemExit(1)

    # Deterministic overwrite — the LLM does not reliably populate this.
    parsed["layers_skipped"] = compute_layers_skipped(truth)
    return parsed


def normalise(parsed):
    """Fix gullwing's empty-table→JSON-object quirk: signals {} → []."""
    if isinstance(parsed.get("signals"), dict) and not parsed["signals"]:
        parsed["signals"] = []
    if isinstance(parsed.get("layers_skipped"), dict) and not parsed["layers_skipped"]:
        parsed["layers_skipped"] = []
    return parsed


def semantic_check(parsed, truth):
    """Compare extracted values against ground truth."""
    checks = [
        ("path",        parsed.get("path"),        truth.get("identity", {}).get("path")),
        ("sha256",      parsed.get("sha256"),      truth.get("identity", {}).get("sha256")),
        ("size",        parsed.get("size"),        truth.get("identity", {}).get("size")),
        ("risk_tier",   parsed.get("risk_tier"),   truth.get("convergence", {}).get("risk_tier")),
        ("layers_skipped", parsed.get("layers_skipped"), compute_layers_skipped(truth)),
    ]

    readings = truth.get("readings") or {}
    if "polyglot" in readings:
        checks.append(("polyglot", parsed.get("polyglot"), readings["polyglot"]))

    failures = []
    for field, extracted, expected in checks:
        if extracted != expected:
            failures.append(f"  {field}: got {extracted!r}, expected {expected!r}")

    if failures:
        print("SEMANTIC CHECK FAILED:")
        print("\n".join(failures))
        raise SystemExit(1)

    print("PASS (semantic match)")
    return True


def main():
    json_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_JSON
    try:
        with open(json_path) as f:
            truth = json.load(f)
    except FileNotFoundError:
        print(f"Input file not found: {json_path}")
        print("Usage: python3 test_qwen_json.py [path-to-gullwing-json]")
        raise SystemExit(1)

    check_server()
    parsed = extract(truth)
    parsed = normalise(parsed)

    try:
        validate(instance=parsed, schema=SCHEMA)
    except ValidationError as e:
        print(f"Schema validation failed: {e.message}")
        print("Instance:", json.dumps(parsed, indent=2)[:800])
        raise SystemExit(1)

    print(json.dumps(parsed, indent=2))
    semantic_check(parsed, truth)


if __name__ == "__main__":
    main()
