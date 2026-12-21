# Paper #2 Reproducible Proof-Pack (`doi:10.5281/zenodo.25207545`)

Self-contained verification package for **Orbit Risk Sentinel v0.4** (`CLM-P2-V04-OVERLAP`).
All paths resolve relative to `--root` (`examples/paper2/`); no external repository or network access is required.

## Contents
- `ORBIT_SENTINEL_V04_CODE_AND_DATA.zip` — public Apache-2.0 archive deposited on Zenodo (`doi:10.5281/zenodo.25207545`).
- `paper2_v04.py` — standard-library verifier checking every digest in `SHA256SUMS.txt` and independently recomputing the 17/18 CI95 interval overlap from raw benchmark rows.
- `spec.json` — certificate specification.
- `CERT-P2-V04-OVERLAP-v2.json` — signed certificate issued with the maintainer key (`bcbb5cbd27eec499`).

## Local verification (offline, zero network)
```bash
star-cert verify examples/paper2/CERT-P2-V04-OVERLAP-v2.json --root examples/paper2 --rerun --allow-exec
```

Change a single byte in `ORBIT_SENTINEL_V04_CODE_AND_DATA.zip` and verification fails with a non-zero exit code.

## Declared limits
- This candidate (`0.2.0rc2`) awaits final independent audit before public release.
- In benchmark #3, event `G_019` remains under-estimated by a factor of `2.4` as disclosed in the paper.
