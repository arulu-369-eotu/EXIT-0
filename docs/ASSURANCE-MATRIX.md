# Public alpha assurance matrix

Scope: engineering research, public synthetic objects only. This report distinguishes verified measurements and blockers.

| Claim | Observable evidence | Status |
|---|---|---|
| Founding tree published intact | 44 exact file readbacks at founding commit | PASS |
| Founding reference job | 51 tests passed; local randomized cross-runtime continuation and hygiene check; workflow 52368613646 | PASS |
| Founding Rust job | Six native typed-ancestry tests, no signature verification | PASS |
| Founding native Swift job | Queued at initial remote review; check live Actions | NOT VERIFIED |
| Maintenance regression | 54 Python-discovered tests, including Node subprocess and local socket checks | LOCAL PASS |
| Maintenance differential campaign | 256 cases: 80 expected valid, 176 expected invalid; full accepted-state views compared; no mismatches | LOCAL PASS |
| Freshness / unseen history | A valid export can omit an unseen revocation or branch | NOT SOLVED |
| Public-network safety and multi-machine failure recovery | No production listener, discovery, confidential transport, or distributed recovery experiment | NOT QUALIFIED |
| Independent scientific validation | Public replication invitation, no external result yet | OPEN |
| Production cryptographic / security audit | No external audit, formal proof, or production certification | NOT PERFORMED |

## Reproduce
```sh
python -m unittest discover -s tests -v
python scripts/conformance_campaign.py
python demo.py
python scripts/verify_release.py
```

The deterministic synthetic differential corpus digest and counts are in [conformance-campaign.json](conformance-campaign.json). Seed material is test-only and must never be used for real credentials. These are self-administered tests of two distinct implementations written for the same specification, not proof of independent external validation or exhaustive security coverage.

## Transport security correction
Previously, each read could receive a new socket timeout. Repeated small progress could prolong an exchange. The maintenance code applies a single monotonic I/O deadline before every send/read, preserving bounded frame sizes. This is an I/O-budget correction, not a network denial-of-service cure or CPU-time bound. Added regressions test expiry between chunks, no send after expiry, and socket-timeout restoration.
