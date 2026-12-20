# Changelog

## 0.2.0rc1 — 2026-12-20

- Six targeted regression tests kill the mutants that survived v0.1: `loads_strict` refuses `NaN`/`Infinity`; `safe_path`
  refuses NUL bytes with a `CertError`; `keygen` never overwrites an existing key; the shape check refuses non-hex
  SHA-256 values and verifier timeouts outside 1..86400 s; `verify --rerun` never executes the verifier after a failed
  hash check.
- Manual mutation harness (`tools/mutation_harness.py`): applies one mutant at a time and restores the code byte for byte.
- Test that the verification code makes no network calls.
- Certificate format unchanged: `star-cert/0.1` (v0.1 certificates verify with v0.2).

## 0.1.0 — 2026-12-15

- First version: canonical JSON, Ed25519 signature, SHA-256 of inputs, outputs and verifier code, optional re-run of
  the verifier; fail-closed checks against hostile certificates.
