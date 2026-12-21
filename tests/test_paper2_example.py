"""End-to-end positive and negative tests for the portable Paper #2 Proof-Pack (examples/paper2/)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from star_cert import cert as C

ROOT = Path(__file__).resolve().parents[1]
PAPER2 = ROOT / "examples" / "paper2"


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "star_cert", *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_paper2_issue_verify_positive_and_one_byte_tamper_negative(tmp_path: Path):
    work = tmp_path / "paper2"
    shutil.copytree(PAPER2, work)

    # Issue certificate using an ephemeral in-memory key (never touches ~/.star/)
    priv = Ed25519PrivateKey.generate()
    spec = json.loads((work / "spec.json").read_text(encoding="utf-8"))
    cert_obj = C.issue(spec, work, priv)
    cert_path = tmp_path / "CERT-P2-V04-OVERLAP-v2.json"
    cert_path.write_text(json.dumps(cert_obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    pub_b64 = cert_obj["issuer"]["public_key"]

    pos = _run_cli("verify", str(cert_path), "--root", str(work), "--key", pub_b64, "--rerun", "--allow-exec")
    assert pos.returncode == 0, pos.stdout + pos.stderr
    assert "VERIFIED" in pos.stdout

    # Negative: flip 1 byte of the archive -> MUST fail with non-zero exit code
    zp = work / "ORBIT_SENTINEL_V04_CODE_AND_DATA.zip"
    raw = bytearray(zp.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    zp.write_bytes(bytes(raw))
    neg = _run_cli("verify", str(cert_path), "--root", str(work), "--key", pub_b64, "--rerun", "--allow-exec")
    assert neg.returncode != 0
    assert "NOT VERIFIED" in neg.stdout


def test_paper2_verifier_rejects_tampered_raw_row_interval(tmp_path: Path):
    """Non-circularity check: altering a single CI95 interval inside raw rows must make paper2_v04.py FAIL."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("paper2_v04", PAPER2 / "paper2_v04.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)

    tampered_zip = tmp_path / "tampered.zip"
    with zipfile.ZipFile(PAPER2 / "ORBIT_SENTINEL_V04_CODE_AND_DATA.zip", "r") as zin:
        data = json.loads(zin.read("orbit_sentinel/bench_oos_v3_output.json").decode("utf-8"))
        # Break one overlapping row's interval so raw recomputation yields 16/18 != 17/18
        for row in data["rows"]:
            if isinstance(row.get("check_v4"), dict) and row["check_v4"].get("ci95"):
                row["check_v4"]["ci95"] = [0.99, 1.0]
                break
        with zipfile.ZipFile(tampered_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                if item.filename == "orbit_sentinel/bench_oos_v3_output.json":
                    zout.writestr(item, json.dumps(data).encode("utf-8"))
                else:
                    zout.writestr(item, zin.read(item.filename))

    ok, info = mod.verify_archive(tampered_zip)
    assert ok is False
    assert info["recomputed_overlap"] != "17/18"
