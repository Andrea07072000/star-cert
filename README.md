# star-cert

**A result you can check, not a result you have to trust.**

`star-cert` turns a computational claim ("this proof checks", "this dataset passes these tests", "this table reproduces the paper") into a small JSON certificate that anyone can verify in seconds:

- **What exactly was checked:** the SHA-256 of every input and of every line of verifier code.
- **Who vouches for it:** an Ed25519 signature over a canonical form of the whole certificate.
- **That it still holds:** `--rerun --allow-exec` executes the recorded verifier again on your machine and compares the exit code and the expected text.

Change one byte of the data, of the verifier, or of the certificate itself, and verification fails. That is tested: the suite flips **every byte**, and 100% of the flips are refused.

```powershell
pip install git+https://github.com/Andrea07072000/star-cert   # or: pip install . from a clone
star-cert verify examples/hello/CERT-EXAMPLE-HELLO-v1.json --root examples/hello --rerun --allow-exec
```

```
ok   format
ok   issuer
ok   signature
ok   inputs:data.csv
ok   code:check.py
ok   rerun
VERIFIED
```

## Issue your own

```powershell
star-cert keygen                                   # writes ~/.star/star_cert_ed25519.pem (never printed)
star-cert issue spec.json -o MY-CERT.json --root .  # runs the verifier; refuses to certify a failing one
star-cert verify MY-CERT.json --root . --rerun --allow-exec --key <your base64 public key>
```

A spec names the inputs, the verifier files, the command and the text a passing run must print. See `examples/hello/spec.json` and the full format in [`star_cert/FORMAT.md`](star_cert/FORMAT.md).

## What it is used for

S.T.A.R. issues a certificate for the results it publishes, starting with the reproducibility table of its second paper on Zenodo. The key whose certificates `star-cert` accepts by default is listed in `star_cert/trusted_keys.json`. Trusting a key is your decision: `--key` lets you verify against any key you choose.

## Limits, stated

- A certificate proves that **these files** passed **this verifier**. It does not prove that the verifier checks the right thing: read the verifier.
- `--rerun --allow-exec` runs code from the certificate's folder on your machine: do it only on material you are willing to execute, ideally in a sandbox.
- v0.2 is tested by the same team that wrote it: 44 tests, every single-byte alteration refused, 23/23 mutants of the original suite plus 6 targeted mutants (non-finite JSON constants, NUL bytes in paths, key overwrite, non-hex hashes, out-of-range timeouts, re-run after a failed hash) killed. **No independent review yet**: one is welcome.
- The verification code makes no network calls (checked by a test).

## License

Apache-2.0. Use it, embed it, build on it, commercially too.
