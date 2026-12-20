"""Acceptance tests of star-cert v0.1 (StarGraph A1).

Thresholds written before running (02_PLANS/STARGRAPH_FEDERAZIONE_E_EC0_EG0_RICERCA.md, A1):
every single-byte alteration of a certificate or of a certified file must make verification fail (100%);
the shipped example certificate verifies, including the re-run of its verifier, with the published key.
"""
import base64
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from star_cert import cert as C  # noqa: E402

EXAMPLE = ROOT / "examples" / "hello"


@pytest.fixture
def setup(tmp_path):
    (tmp_path / "data.txt").write_bytes(b"h(4,4) <= 93\n")
    (tmp_path / "check.py").write_text("print(open('data.txt').read().strip()); print('PASS')\n")
    key = Ed25519PrivateKey.generate()
    spec = {"id": "CERT-T", "claim": {"statement": "toy"}, "inputs": ["data.txt"], "verifier_files": ["check.py"],
            "verifier": {"argv": ["{python}", "check.py"], "expect_stdout_contains": "PASS"}, "outputs": []}
    cert = C.issue(spec, tmp_path, key, now="2026-12-15T00:00:00+00:00")
    raw = C.public_raw(key.public_key())
    trusted = {C.key_id(raw): base64.b64encode(raw).decode()}
    return tmp_path, cert, trusted, key


def _verify_bytes(blob: bytes, root, trusted, rerun=False) -> bool:
    try:
        data = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return C.verify(data, root, trusted, rerun)["ok"]


def test_roundtrip_and_rerun(setup):
    root, cert, trusted, _ = setup
    assert C.verify(cert, root, trusted, rerun=True)["ok"]


def test_every_byte_of_the_certificate_matters(setup):
    root, cert, trusted, _ = setup
    blob = (json.dumps(cert, indent=1, ensure_ascii=False) + "\n").encode()
    assert _verify_bytes(blob, root, trusted)
    survivors = [i for i in range(len(blob)) if _verify_bytes(blob[:i] + bytes([blob[i] ^ 0x01]) + blob[i + 1:],
                                                              root, trusted)]
    assert survivors == [], f"{len(survivors)}/{len(blob)} altered bytes still verify"


def test_every_byte_of_certified_files_matters(setup):
    root, cert, trusted, _ = setup
    for name in ("data.txt", "check.py"):
        orig = (root / name).read_bytes()
        for i in range(len(orig)):
            (root / name).write_bytes(orig[:i] + bytes([orig[i] ^ 0x01]) + orig[i + 1:])
            assert not C.verify(cert, root, trusted)["ok"], (name, i)
        (root / name).write_bytes(orig)
        assert C.verify(cert, root, trusted)["ok"]


def test_untrusted_or_swapped_key_is_refused(setup):
    root, cert, trusted, _ = setup
    assert not C.verify(cert, root, {})["ok"]
    other = Ed25519PrivateKey.generate()
    forged = dict(cert)
    raw = C.public_raw(other.public_key())
    forged["issuer"] = {"key_id": C.key_id(raw), "public_key": base64.b64encode(raw).decode()}
    forged["signature"] = base64.b64encode(other.sign(C.canonical(forged))).decode()
    assert not C.verify(forged, root, trusted)["ok"]          # validly signed, but by a key nobody trusts


def test_failing_verifier_is_never_certified(setup):
    root, _, _, key = setup
    spec = {"id": "X", "claim": {}, "inputs": ["data.txt"],
            "verifier": {"argv": ["{python}", "-c", "raise SystemExit(1)"]}}
    with pytest.raises(C.CertError):
        C.issue(spec, root, key)


def test_rerun_catches_a_verifier_that_now_fails(setup):
    root, cert, trusted, _ = setup
    bad = json.loads(json.dumps(cert))
    bad["verifier"]["expect_stdout_contains"] = "NEVER PRINTED"
    assert not C.verify(bad, root, trusted, rerun=True)["ok"]   # the signature check fails first: content changed
    assert C.verify(cert, root, trusted, rerun=True)["ok"]


def test_missing_and_extra_fields_fail_closed(setup):
    root, cert, trusted, _ = setup
    for k in C.REQUIRED:
        assert not C.verify({x: v for x, v in cert.items() if x != k}, root, trusted)["ok"], k
    assert not C.verify({**cert, "note": "x"}, root, trusted)["ok"]
    assert not C.verify([], root, trusted)["ok"]


def test_shipped_example_verifies_with_rerun():
    data = json.loads((EXAMPLE / "CERT-EXAMPLE-HELLO-v1.json").read_text(encoding="utf-8"))
    res = C.verify(data, EXAMPLE, None, True)
    assert res["ok"], res["checks"]


def _resign(cert, key, **changes):
    """A certificate validly signed by the trusted key but with content that must still be refused."""
    c = json.loads(json.dumps(cert))
    for path, value in changes.items():
        node = c
        *head, last = path.split("__")
        for h in head:
            node = node[h]
        node[last] = value
    c["signature"] = base64.b64encode(key.sign(C.canonical(c))).decode()
    return c


def test_signed_but_invalid_content_is_refused(setup):
    root, cert, trusted, key = setup
    assert C.verify(_resign(cert, key), root, trusted, rerun=True)["ok"]          # control: re-signing alone is fine
    assert not C.verify(_resign(cert, key, format="star-cert/9.9"), root, trusted)["ok"]
    assert not C.verify(_resign(cert, key, verdict="FAIL"), root, trusted)["ok"]
    assert not C.verify(_resign(cert, key, note="extra"), root, trusted)["ok"]


def test_key_id_must_be_bound_to_the_key(setup):
    root, cert, trusted, key = setup
    fake = "0" * 16
    c = _resign(cert, key, issuer__key_id=fake)
    assert not C.verify(c, root, {fake: cert["issuer"]["public_key"]})["ok"]


def test_rerun_checks_exit_code_and_text(setup):
    root, cert, trusted, key = setup
    assert not C.verify(_resign(cert, key, verifier__expect_rc=3), root, trusted, rerun=True)["ok"]
    assert not C.verify(_resign(cert, key, verifier__expect_stdout_contains="NEVER"), root, trusted, rerun=True)["ok"]
    # without --rerun the verifier is not executed, so these pass the static checks: that is the documented contract
    assert C.verify(_resign(cert, key, verifier__expect_rc=3), root, trusted)["ok"]


def test_missing_certified_file_fails(setup):
    root, cert, trusted, _ = setup
    (root / "data.txt").unlink()
    assert not C.verify(cert, root, trusted)["ok"]


def test_issue_requires_the_expected_text(setup):
    root, _, _, key = setup
    spec = {"id": "X", "claim": {}, "inputs": ["data.txt"],
            "verifier": {"argv": ["{python}", "check.py"], "expect_stdout_contains": "NOT IN THE OUTPUT"}}
    with pytest.raises(C.CertError):
        C.issue(spec, root, key)


# ---------------------------------------------------------------- S0-6 (Stadio 0, 17/12): fail closed on hostile input
from star_cert.__main__ import main  # noqa: E402


def _resign_raw(cert, key):
    c = {k: v for k, v in cert.items() if k != "signature"}
    c["signature"] = base64.b64encode(key.sign(C.canonical(c))).decode()
    return c


@pytest.mark.parametrize("bad", ["../secret_outside.txt", "ABS", "sub/../../secret_outside.txt"])
def test_issue_and_verify_refuse_paths_outside_the_root(setup, bad):
    root, cert, trusted, key = setup
    outside = root.parent / "secret_outside.txt"
    outside.write_text("secret")
    p = str(outside.resolve()) if bad == "ABS" else bad
    spec = {"id": "X", "claim": {}, "inputs": [p], "verifier": {"argv": ["{python}", "check.py"], "expect_stdout_contains": "PASS"}}
    with pytest.raises(C.CertError):
        C.issue(spec, root, key)
    forged = _resign_raw({**cert, "inputs": [{"path": p, "sha256": C.sha256_file(outside)}]}, key)
    assert C.verify(forged, root, trusted)["ok"] is False


def test_verify_refuses_symlink_escaping_root(setup):
    root, cert, trusted, key = setup
    outside = root.parent / "secret_link_target.txt"
    outside.write_text("secret")
    try:
        (root / "link.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this system")
    forged = _resign_raw({**cert, "inputs": [{"path": "link.txt", "sha256": C.sha256_file(outside)}]}, key)
    assert C.verify(forged, root, trusted)["ok"] is False


def test_cli_rerun_requires_explicit_allow_exec(setup, tmp_path_factory):
    root, cert, trusted, key = setup
    cp = tmp_path_factory.mktemp("c") / "cert.json"
    cp.write_text(json.dumps(cert), encoding="utf-8")
    k = trusted[cert["issuer"]["key_id"]]
    assert main(["verify", str(cp), "--root", str(root), "--key", k, "--rerun"]) != 0
    assert main(["verify", str(cp), "--root", str(root), "--key", k, "--rerun", "--allow-exec"]) == 0


def test_duplicate_keys_and_nan_are_rejected(setup, tmp_path_factory):
    root, cert, trusted, key = setup
    d = tmp_path_factory.mktemp("d")
    good = json.dumps(cert)
    dup = d / "dup.json"
    dup.write_text(good[:-1] + ', "verdict": "PASS"}', encoding="utf-8")
    k = trusted[cert["issuer"]["key_id"]]
    assert main(["verify", str(dup), "--root", str(root), "--key", k]) != 0
    nan = d / "nan.json"
    nan.write_text(good.replace('"timeout": 600', '"timeout": NaN'), encoding="utf-8")
    assert main(["verify", str(nan), "--root", str(root), "--key", k]) != 0
    with pytest.raises((C.CertError, ValueError)):
        C.canonical({"x": float("nan")})


def test_malformed_key_and_corrupted_types_fail_closed(setup, tmp_path_factory):
    root, cert, trusted, key = setup
    cp = tmp_path_factory.mktemp("m") / "cert.json"
    cp.write_text(json.dumps(cert), encoding="utf-8")
    assert main(["verify", str(cp), "--root", str(root), "--key", "!!!not-base64!!!"]) != 0
    for bad in ({**cert, "inputs": "not-a-list"}, {**cert, "inputs": [42]}, {**cert, "code": None},
                {**cert, "issuer": "x"}, {**cert, "verifier": {"argv": "x"}}):
        assert C.verify(_resign_raw(bad, key), root, trusted)["ok"] is False


def test_keygen_with_passphrase_encrypts_private_key(tmp_path):
    kp = tmp_path / "k.pem"
    C.keygen(kp, passphrase=b"test-pass-2026")
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in kp.read_bytes()
    with pytest.raises((TypeError, ValueError, C.CertError)):
        C.load_private(kp)
    assert C.load_private(kp, passphrase=b"test-pass-2026") is not None


# ---------------------------------------------------------------- S0-6 round 2 (external audit, 17/12)
@pytest.mark.parametrize("bad", [
    lambda c: c.update(inputs=""), lambda c: c.update(outputs={}), lambda c: c.update(code={"verifier_files": ""}),
    lambda c: c.update(inputs=[{"path": "data.txt"}]), lambda c: c.update(inputs=[{"path": "data.txt", "sha256": "x"}]),
    lambda c: c["verifier"].update(argv=[]), lambda c: c["verifier"].pop("cwd"), lambda c: c["verifier"].pop("timeout"),
    lambda c: c["verifier"].update(expect_rc=True), lambda c: c["verifier"].update(timeout=-1),
    lambda c: c["verifier"].update(expect_stdout_contains=5),
])
def test_signed_certificate_with_wrong_shapes_fails_closed(setup, bad):
    root, cert, trusted, key = setup
    c = json.loads(json.dumps(cert))
    bad(c)
    c = _resign_raw(c, key)
    assert C.verify(c, root, trusted)["ok"] is False
    assert C.verify(c, root, trusted, rerun=True)["ok"] is False      # never raises


def test_cli_missing_file_and_encrypted_key_fail_cleanly(setup, tmp_path):
    assert main(["verify", str(tmp_path / "missing.json")]) != 0
    kp = tmp_path / "enc.pem"
    C.keygen(kp, passphrase=b"pw-2026")
    with pytest.raises(C.CertError):
        C.load_private(kp)
