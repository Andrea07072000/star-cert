"""star-cert command line.

    star-cert keygen                      create ~/.star/star_cert_ed25519.pem (never printed)
    star-cert issue SPEC.json -o CERT.json [--root DIR]
    star-cert verify CERT.json [--root DIR] [--rerun --allow-exec] [--key B64 PUBKEY]
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

from . import cert as C


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="star-cert")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    i = sub.add_parser("issue")
    i.add_argument("spec")
    i.add_argument("-o", "--out", required=True)
    i.add_argument("--root", default=".")
    v = sub.add_parser("verify")
    v.add_argument("cert")
    v.add_argument("--root", default=".")
    v.add_argument("--rerun", action="store_true")
    v.add_argument("--allow-exec", action="store_true",
                   help="required with --rerun: you accept running the certificate's command on this machine")
    v.add_argument("--key", help="trust this base64 public key instead of trusted_keys.json")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            print(C.keygen())
            return 0
        if a.cmd == "issue":
            spec = json.loads(Path(a.spec).read_text(encoding="utf-8"))
            cert = C.issue(spec, Path(a.root).resolve(), C.load_private())
            Path(a.out).write_text(json.dumps(cert, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"issued {cert['id']} -> {a.out}")
            return 0
        if a.rerun and not a.allow_exec:   # S0-6: re-running a command from a file is an explicit choice
            print("ERROR --rerun executes the command written in the certificate: add --allow-exec to accept",
                  file=sys.stderr)
            return 2
        try:
            data = C.loads_strict(Path(a.cert).read_bytes().decode("utf-8"))
        except OSError as e:
            print(f"FAIL format: cannot read the certificate ({e.__class__.__name__})")
            return 1
        except (UnicodeDecodeError, json.JSONDecodeError, C.CertError) as e:
            print(f"FAIL format: not valid strict JSON ({e.__class__.__name__}: {str(e)[:120]})")
            return 1
        trusted = None
        if a.key:
            try:
                raw = base64.b64decode(a.key, validate=True)
                if len(raw) != 32:
                    raise ValueError("an Ed25519 public key is 32 bytes")
            except (ValueError, TypeError) as e:
                print(f"ERROR --key is not a base64 Ed25519 public key ({e.__class__.__name__})", file=sys.stderr)
                return 2
            trusted = {C.key_id(raw): a.key}
        res = C.verify(data, Path(a.root).resolve(), trusted, a.rerun)
        for name, ok, detail in res["checks"]:
            print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"  ({detail})"))
        print("VERIFIED" if res["ok"] else "NOT VERIFIED")
        return 0 if res["ok"] else 1
    except C.CertError as e:
        print(f"ERROR {e}", file=sys.stderr)
        return 2


def entry() -> None:
    sys.exit(main())


if __name__ == "__main__":
    entry()
