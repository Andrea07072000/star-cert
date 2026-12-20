# star-cert v0.1 — certificate format

A star-cert certificate is a JSON object that binds a **claim** to the exact bytes it depends on and to the command that
checks it, signed with **Ed25519**. Anyone can verify it without trusting the issuer's word: the format, the verifier
(`tools/star_cert/cert.py`, standard library + `cryptography`) and the certificates are open.

| Field | Content |
|---|---|
| `format` | `"star-cert/0.1"` |
| `id` | certificate id, e.g. `CERT-CC19-P44-P45-v1` |
| `claim` | free object: `claim_id`, `doi`, `statement`, `scope` (what the certificate does and does NOT cover) |
| `inputs` | list of `{path, sha256}`: data, proofs, papers the claim depends on (paths relative to the root) |
| `code` | `{commit, verifier_files: [{path, sha256}]}`: repository commit at issue time and the verifier's own code |
| `environment` | `{python, implementation, system}` at issue time |
| `verifier` | `{argv, cwd, expect_rc, expect_stdout_contains, timeout}`; `"{python}"` in argv means the current interpreter |
| `outputs` | list of `{path, sha256}` produced by the verifier (may be empty) |
| `verdict` | `"PASS"`: a verifier that fails is never certified |
| `issued_at` | ISO 8601 UTC |
| `issuer` | `{key_id, public_key}`: `key_id` = first 16 hex of SHA-256 of the raw 32-byte public key; key in base64 |
| `signature` | base64 Ed25519 signature of the **canonical form**: every field except `signature`, `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, UTF-8 |

No other field is allowed; a missing or extra field fails verification.

## Verification (in order, fail-closed)

1. format: exact field set, `format` and `verdict` values;
2. issuer: public key decodes, `key_id` matches it, key is in `trusted_keys.json` (or given with `--key`);
3. signature over the canonical form;
4. SHA-256 of every input, output and verifier file under `--root`;
5. only with `--rerun --allow-exec`, and only if 1–4 passed: run the verifier, check exit code and expected text.

```
python -m tools.star_cert verify 16_EVIDENCE/STAR_CERT_2026-12-15/CERT-CC19-P44-P45-v1.json --rerun --allow-exec
```

## Measured guarantees (tests/test_star_cert.py, tools/star_cert/mutation_check.py)

- every single-byte alteration of a certificate file, and of every certified file in the test fixture, fails: 100%;
- validly signed but invalid content (wrong format, verdict, extra field, unbound key id) fails;
- mutation check: 23/23 mutants of `cert.py` killed.

## Limits (declared)

- `--rerun --allow-exec` executes the command written in the certificate: run it only on certificates signed by a key you trust
  (the tool checks the signature first, but trust in the key is your decision).
- A certificate proves that **these bytes** passed **this check**; it does not prove that the check is the right one.
  That is what `claim.scope` must say in plain words.
- One signing key today, held by the lab; no revocation list yet (v0.2).
