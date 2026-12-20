"""Regression tests that kill the six mutants that survived the v0.1 mutation run (SC03, SC04, SC06, SC09, SC11, SC16).

Each test targets the exact check a mutant removes. Where the overall verification would fail anyway for another reason
(SC09, SC11, SC16), the test asserts the specific behaviour, not only the final verdict; otherwise the mutant survives.
"""
import base64
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from star_cert import cert as C  # noqa: E402


def _issue(tmp_path, verifier_src="print('PASS')\n"):
    (tmp_path / "data.txt").write_bytes(b"h(4,4) <= 93\n")
    (tmp_path / "check.py").write_text(verifier_src)
    key = Ed25519PrivateKey.generate()
    spec = {"id": "CERT-M", "claim": {"statement": "toy"}, "inputs": ["data.txt"], "verifier_files": ["check.py"],
            "verifier": {"argv": ["{python}", "check.py"], "expect_stdout_contains": "PASS"}, "outputs": []}
    cert = C.issue(spec, tmp_path, key, now="2026-12-20T00:00:00+00:00")
    raw = C.public_raw(key.public_key())
    return cert, key, {C.key_id(raw): base64.b64encode(raw).decode()}


def _resign(cert, key):
    cert = {k: v for k, v in cert.items() if k != "signature"}
    cert["signature"] = base64.b64encode(key.sign(C.canonical(cert))).decode()
    return cert


@pytest.mark.parametrize("text", ['{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'])
def test_sc03_loads_strict_refuses_non_standard_constants(text):
    with pytest.raises(C.CertError):
        C.loads_strict(text)


def test_sc04_safe_path_refuses_nul_byte_with_certerror(tmp_path):
    with pytest.raises(C.CertError):
        C.safe_path(tmp_path, "a\x00b")


def test_sc06_keygen_never_overwrites_an_existing_key(tmp_path):
    key = tmp_path / "k.pem"
    C.keygen(key)
    before = key.read_bytes()
    with pytest.raises(C.CertError):
        C.keygen(key)
    assert key.read_bytes() == before


def test_sc09_shape_check_refuses_non_hex_sha256(tmp_path):
    cert, key, trusted = _issue(tmp_path)
    cert["inputs"][0]["sha256"] = "g" * 64
    cert = _resign(cert, key)
    assert C._shape_error(cert) is not None
    res = C.verify(cert, tmp_path, trusted)
    assert not res["ok"] and res["checks"][-1][0] == "format"


@pytest.mark.parametrize("timeout", [0, -1, 86401, 99999])
def test_sc11_shape_check_refuses_timeout_out_of_range(tmp_path, timeout):
    cert, key, trusted = _issue(tmp_path)
    cert["verifier"]["timeout"] = timeout
    cert = _resign(cert, key)
    assert C._shape_error(cert) is not None
    res = C.verify(cert, tmp_path, trusted)
    assert not res["ok"] and res["checks"][-1][0] == "format"


def test_sc16_rerun_never_executes_the_verifier_after_a_failed_hash(tmp_path):
    marker = tmp_path / "ran.marker"
    cert, _, trusted = _issue(tmp_path, "open('ran.marker', 'w').write('x'); print('PASS')\n")
    marker.unlink()                                  # issue() ran the verifier once: start from a clean state
    (tmp_path / "data.txt").write_bytes(b"tampered\n")
    res = C.verify(cert, tmp_path, trusted, rerun=True)
    assert not res["ok"]
    assert not marker.exists(), "the verifier command ran although a certified file had changed"
    assert all(name != "rerun" for name, _, _ in res["checks"])
