"""Manual mutation harness for star-cert: apply one mutant at a time, run the test suite, always restore the code.

Usage:  python tools/mutation_harness.py            (all mutants)
        python tools/mutation_harness.py SC16 SC06  (some)
A mutant is KILLED when at least one test fails with it applied. The original file is restored byte for byte after
every mutant (try/finally) and checked against its SHA-256 at the end.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "star_cert" / "cert.py"
MUTANTS = {
    "SC03": ("return json.loads(text, object_pairs_hook=_no_dup, parse_constant=_no_const)",
             "return json.loads(text, object_pairs_hook=_no_dup)"),
    "SC04": ('if not isinstance(rel, str) or not rel or "\\x00" in rel:', "if not isinstance(rel, str) or not rel:"),
    "SC06": ("    if path.exists():\n        raise CertError(f\"key already exists", "    if False:\n        raise CertError(f\"key already exists"),
    "SC09": (' and set(e["sha256"]) <= _HEX64)', ")"),
    "SC11": (' or not 0 < v["timeout"] <= 86400:', ":"),
    "SC16": ("if rerun and all(c[1] for c in checks):", "if rerun:"),
}


def main(ids: list[str]) -> int:
    original = TARGET.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    text = original.decode("utf-8")
    results = {}
    for mid in ids or list(MUTANTS):
        old, new = MUTANTS[mid]
        if text.count(old) != 1:
            results[mid] = "NOT_APPLICABLE (pattern not found exactly once)"
            continue
        try:
            TARGET.write_bytes(text.replace(old, new).encode("utf-8"))
            r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", str(ROOT / "tests")],
                               cwd=ROOT, capture_output=True, text=True, timeout=900)
            results[mid] = "KILLED" if r.returncode != 0 else "SURVIVED"
        finally:
            TARGET.write_bytes(original)
    restored = hashlib.sha256(TARGET.read_bytes()).hexdigest() == digest
    print(json.dumps({"results": results, "code_restored_byte_for_byte": restored}, indent=1))
    return 0 if restored and all(v == "KILLED" for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
