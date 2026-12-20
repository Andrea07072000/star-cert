"""Core of star-cert v0.1: canonical form, Ed25519 signature, issue and verify.

A certificate binds a claim to the exact bytes it depends on (inputs, verifier code), to the commit and environment
it was produced in, to the command that checks it and to its outputs, and is signed with Ed25519. Anyone can verify:
  1. the format and the issuer key (trusted list or explicit key);
  2. the signature over the canonical JSON (every field except "signature");
  3. the SHA-256 of every input and output file under a root folder;
  4. optionally (--rerun, only after 1-3 pass) the verifier command: exit code and expected text.
Standard library + `cryptography` only.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import FORMAT

REQUIRED = ("format", "id", "claim", "inputs", "code", "environment", "verifier", "outputs", "verdict", "issued_at",
            "issuer", "signature")
DEFAULT_KEY = Path.home() / ".star" / "star_cert_ed25519.pem"
TRUSTED = Path(__file__).with_name("trusted_keys.json")


class CertError(Exception):
    pass


def canonical(obj: dict[str, Any]) -> bytes:
    body = {k: v for k, v in obj.items() if k != "signature"}
    try:   # S0-6: NaN/Infinity have no canonical JSON form
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except ValueError as e:
        raise CertError(f"not canonical JSON: {e}") from None


def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise CertError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _no_const(name: str) -> Any:
    raise CertError(f"non-standard JSON constant: {name}")


def loads_strict(text: str) -> Any:
    """S0-6: JSON with duplicate keys or NaN/Infinity is refused (two parsers must never read two documents)."""
    return json.loads(text, object_pairs_hook=_no_dup, parse_constant=_no_const)


def safe_path(root: Path, rel: Any) -> Path:
    """S0-6: a certified path is relative, has no '..', and resolves inside root (no symlink escape)."""
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise CertError(f"bad path: {rel!r}")
    pp = Path(rel)
    if pp.is_absolute() or pp.drive or rel.startswith(("/", "\\")) or ".." in pp.parts or ".." in rel.replace("\\", "/").split("/"):
        raise CertError(f"path outside the root: {rel!r}")
    base = root.resolve()
    f = (base / pp).resolve()
    if f != base and base not in f.parents:
        raise CertError(f"path escapes the root (symlink?): {rel!r}")
    return f


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def public_raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def keygen(path: Path = DEFAULT_KEY, passphrase: bytes | None = None) -> str:
    if path.exists():
        raise CertError(f"key already exists, not overwritten: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    path.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        (serialization.BestAvailableEncryption(passphrase) if passphrase
                                         else serialization.NoEncryption())))
    try:
        path.chmod(0o600)
    except OSError:
        pass
    raw = public_raw(priv.public_key())
    return json.dumps({"key_id": key_id(raw), "public_key": base64.b64encode(raw).decode()})


def load_private(path: Path = DEFAULT_KEY, passphrase: bytes | None = None) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase)
    except (TypeError, ValueError) as e:     # encrypted key without passphrase, wrong passphrase, not a PEM
        raise CertError(f"cannot load the private key ({type(e).__name__}): a passphrase may be needed") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise CertError("not an Ed25519 key")
    return key


def _run(argv: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    argv = [sys.executable if a == "{python}" else a for a in argv]
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def _hash_list(paths: list[str], root: Path) -> list[dict[str, str]]:
    out = []
    if not isinstance(paths, list):
        raise CertError("a path list is required")
    for p in paths:
        f = safe_path(root, p)
        if not f.is_file():
            raise CertError(f"missing file: {p}")
        out.append({"path": p, "sha256": sha256_file(f)})
    return out


def _git_commit(root: Path) -> str | None:
    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=30)
        return r.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def issue(spec: dict[str, Any], root: Path, key: Ed25519PrivateKey, now: str | None = None) -> dict[str, Any]:
    """Run the verifier; only if it passes, hash everything and sign. A failing verifier is never certified."""
    v = spec["verifier"]
    r = _run(v["argv"], safe_path(root, v.get("cwd", ".")) if v.get("cwd", ".") != "." else root,
             v.get("timeout", 600))
    if r.returncode != v.get("expect_rc", 0) or v.get("expect_stdout_contains", "") not in r.stdout:
        raise CertError(f"verifier did not pass (rc {r.returncode}); nothing certified. tail: {r.stdout[-300:]!r}")
    raw = public_raw(key.public_key())
    cert = {
        "format": FORMAT,
        "id": spec["id"],
        "claim": spec["claim"],
        "inputs": _hash_list(spec["inputs"], root),
        "code": {"commit": _git_commit(root), "verifier_files": _hash_list(spec.get("verifier_files", []), root)},
        "environment": {"python": platform.python_version(), "implementation": platform.python_implementation(),
                        "system": platform.system()},
        "verifier": {"argv": v["argv"], "cwd": v.get("cwd", "."), "expect_rc": v.get("expect_rc", 0),
                     "expect_stdout_contains": v.get("expect_stdout_contains", ""), "timeout": v.get("timeout", 600)},
        "outputs": _hash_list(spec.get("outputs", []), root),
        "verdict": "PASS",
        "issued_at": now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "issuer": {"key_id": key_id(raw), "public_key": base64.b64encode(raw).decode()},
    }
    cert["signature"] = base64.b64encode(key.sign(canonical(cert))).decode()
    return cert


_HEX64 = frozenset("0123456789abcdef")


def _shape_error(cert: dict[str, Any]) -> str | None:
    """S0-6 round 2: every field a check iterates over or executes has the exact expected type. An empty string or
    dict would iterate zero times and 'pass'; a missing verifier field would crash --rerun. None = well formed."""
    def entries(v: Any, name: str) -> str | None:
        if not isinstance(v, list):
            return f"{name} is not a list"
        for e in v:
            if not (isinstance(e, dict) and isinstance(e.get("path"), str) and isinstance(e.get("sha256"), str)
                    and len(e["sha256"]) == 64 and set(e["sha256"]) <= _HEX64):
                return f"{name} entry is malformed"
        return None
    for name in ("inputs", "outputs"):
        if (why := entries(cert.get(name), name)):
            return why
    code = cert.get("code")
    if not isinstance(code, dict) or (why := entries(code.get("verifier_files", []), "code.verifier_files")):
        return why or "code is not an object"
    v = cert.get("verifier")
    if not isinstance(v, dict):
        return "verifier is not an object"
    if not (isinstance(v.get("argv"), list) and v["argv"] and all(isinstance(a, str) for a in v["argv"])):
        return "verifier.argv must be a non-empty list of strings"
    if not isinstance(v.get("cwd"), str):
        return "verifier.cwd must be a string"
    if type(v.get("expect_rc")) is not int:
        return "verifier.expect_rc must be an integer"
    if not isinstance(v.get("expect_stdout_contains"), str):
        return "verifier.expect_stdout_contains must be a string"
    if type(v.get("timeout")) is not int or not 0 < v["timeout"] <= 86400:
        return "verifier.timeout must be an integer in 1..86400"
    if not isinstance(cert.get("issuer"), dict):
        return "issuer is not an object"
    return None


def trusted_keys(path: Path = TRUSTED) -> dict[str, str]:
    if not path.is_file():
        return {}
    return {k["key_id"]: k["public_key"] for k in json.loads(path.read_text(encoding="utf-8"))["keys"]}


def verify(cert: Any, root: Path, trusted: dict[str, str] | None = None, rerun: bool = False) -> dict[str, Any]:
    """Return {"ok": bool, "checks": [(name, ok, detail)]}. Fails closed: any doubt is a failure."""
    checks: list[tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> bool:
        checks.append((name, ok, detail))
        return ok

    def result() -> dict[str, Any]:
        return {"ok": bool(checks) and all(c[1] for c in checks), "checks": checks}

    if not isinstance(cert, dict):
        add("format", False, "not a JSON object")
        return result()
    missing = [k for k in REQUIRED if k not in cert]
    extra = [k for k in cert if k not in REQUIRED]
    if not add("format", cert.get("format") == FORMAT and not missing and not extra and cert.get("verdict") == "PASS",
               f"missing {missing} extra {extra}"):
        return result()
    if (why := _shape_error(cert)):
        add("format", False, why)
        return result()
    try:
        raw = base64.b64decode(cert["issuer"]["public_key"], validate=True)
        pub = Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError, KeyError, AttributeError):
        add("issuer", False, "bad public key")
        return result()
    trusted = trusted_keys() if trusted is None else trusted
    kid = cert["issuer"].get("key_id")
    if not add("issuer", kid == key_id(raw) and trusted.get(kid) == cert["issuer"]["public_key"],
               f"key {kid} not in the trusted list or not matching"):
        return result()
    try:
        pub.verify(base64.b64decode(cert["signature"], validate=True), canonical(cert))
        add("signature", True)
    except (InvalidSignature, ValueError, TypeError, CertError):
        add("signature", False, "signature does not match the content")
        return result()
    try:   # S0-6: a signed but malformed certificate fails closed, it never raises
        entries = [(g, e) for g in ("inputs", "outputs") for e in cert[g]] + \
                  [("code", e) for e in cert["code"].get("verifier_files", [])]
        for group, e in entries:
            try:
                f = safe_path(root, e["path"])
                good = f.is_file() and sha256_file(f) == e["sha256"]
            except CertError as err:
                good, f = False, str(err)
            add(f"{group}:{e['path']}", good, "missing, changed or outside the root")
        v = cert["verifier"]
        if not (isinstance(v["argv"], list) and all(isinstance(a, str) for a in v["argv"])):
            raise TypeError("verifier.argv must be a list of strings")
    except (TypeError, KeyError, AttributeError) as e:
        add("format", False, f"malformed certificate ({type(e).__name__})")
        return result()
    if rerun and all(c[1] for c in checks):
        try:
            r = _run(v["argv"], safe_path(root, v["cwd"]) if v["cwd"] != "." else root, int(v["timeout"]))
            add("rerun", r.returncode == v["expect_rc"] and v["expect_stdout_contains"] in r.stdout,
                f"rc {r.returncode}")
        except (OSError, subprocess.SubprocessError, CertError, ValueError, TypeError) as e:
            add("rerun", False, repr(e)[:200])
    return result()
