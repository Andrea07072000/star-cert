"""Portable verifier for Paper #2 (Orbit Risk Sentinel v0.4, doi:10.5281/zenodo.25207545).

Resolves ORBIT_SENTINEL_V04_CODE_AND_DATA.zip relative to the current working directory (--root)
or an explicit CLI path argument. Zero hardcoded laboratory paths; standard library only.

Checks independently:
1. Every file listed in SHA256SUMS.txt inside the archive matches its recorded SHA-256 digest.
2. Recomputes the interval overlap between check_v4.ci95 and ref.ci95 directly from the raw rows
   of orbit_sentinel/bench_oos_v3_output.json (never trusting only the summary field).
3. Verifies the recomputed k/n matches both summary.v4_check_overlaps_ref.text and "17/18".
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import zipfile
from pathlib import Path


def _intervals_overlap(a: list[float], b: list[float]) -> bool:
    return max(float(a[0]), float(b[0])) <= min(float(a[1]), float(b[1]))


def verify_archive(zip_path: Path) -> tuple[bool, dict]:
    if not zip_path.is_file():
        return False, {"error": f"archive not found: {zip_path}"}
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(zip_path) as z:
            z.extractall(tmp)
        root = Path(tmp)
        sums_path = root / "SHA256SUMS.txt"
        if not sums_path.is_file():
            return False, {"error": "SHA256SUMS.txt missing"}
        lines = [ln.split() for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        bad = []
        for ln in lines:
            digest, name = ln[0], ln[-1].lstrip("*")
            target = root / name
            if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                bad.append(name)
        out = json.loads((root / "orbit_sentinel/bench_oos_v3_output.json").read_text(encoding="utf-8"))
        rows = out.get("rows", [])
        n_checked = 0
        k_overlap = 0
        for row in rows:
            cv4 = row.get("check_v4")
            ref = row.get("ref")
            if isinstance(cv4, dict) and isinstance(ref, dict) and cv4.get("ci95") and ref.get("ci95"):
                n_checked += 1
                if _intervals_overlap(cv4["ci95"], ref["ci95"]):
                    k_overlap += 1
        recomputed = f"{k_overlap}/{n_checked}"
        reported = out.get("summary", {}).get("v4_check_overlaps_ref", {}).get("text")
        ok = (not bad) and (len(lines) > 0) and (recomputed == "17/18") and (recomputed == reported)
        return ok, {
            "files_verified": len(lines) - len(bad),
            "files_total": len(lines),
            "bad_files": bad,
            "recomputed_overlap": recomputed,
            "reported_overlap": reported,
        }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    zip_path = Path(args[0]) if args else Path("ORBIT_SENTINEL_V04_CODE_AND_DATA.zip")
    ok, info = verify_archive(zip_path)
    print(f"zip files checked against SHA256SUMS.txt: {info.get('files_verified', 0)}/{info.get('files_total', 0)}")
    print(f"recomputed v0.4 interval overlaps: {info.get('recomputed_overlap')} (reported: {info.get('reported_overlap')})")
    if info.get("error"):
        print(f"error: {info['error']}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
