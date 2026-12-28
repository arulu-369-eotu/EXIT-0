# Release evidence — 0.1.0

The founding public alpha was checked locally with Python 3.12.16, Node.js 24.24.0, and cryptography 50.0.0.

- 51 Python-discovered tests passed, including separate Node subprocess checks and connected-local-socket frame validation, comparison and continuation.
- A live local randomized continuation challenge passed across Python and Node.
- The bundled public challenge artifacts passed the self-consistency check. They are not independent attestation.
- Basic credential-marker and required-file hygiene checks passed. This is not a comprehensive secret scan.
- Rust and Swift ancestry modules were authored with six tests each. Their native toolchains were not available in the initial local environment; CI results must be checked separately.

Commands: `python -m unittest discover -s tests -v`, `python demo.py`, `python scripts/verify_release.py`. No third-party audit, production deployment, external provider-loss experiment, or worldwide novelty verification has occurred.
