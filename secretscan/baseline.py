"""`.secretscan-baseline.json`: accepted findings, stored as fingerprints only."""

from __future__ import annotations

import json
from pathlib import Path

from .scanner import Finding

BASELINE_NAME = ".secretscan-baseline.json"


def write_baseline(path: Path, findings: list[Finding]) -> None:
    entries = sorted({(f.fingerprint, f.rule_id, f.path.replace("\\", "/")) for f in findings})
    data = {"version": 1, "note": "fingerprints only; no secret values are stored",
            "findings": [{"fingerprint": fp, "rule_id": r, "path": p} for fp, r, p in entries]}
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    return {e["fingerprint"] for e in json.loads(path.read_text(encoding="utf-8")).get("findings", [])}


def apply_baseline(findings: list[Finding], fingerprints: set[str]) -> list[Finding]:
    return [f for f in findings if f.fingerprint not in fingerprints]
