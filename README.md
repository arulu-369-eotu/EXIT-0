# EXIT/0
## The Exit-Complete Internet
**Public research alpha 0.1.0 • 2026-12-28 • Apache-2.0**

> A digital system does not truly belong to its users if they cannot continue using its state after the system that created it is gone.

The proposed revolution: replace the platform as the unit of continuity with an independently verifiable, authority-bearing digital object. EXIT/0 is a proposed open protocol and portable state-machine kernel, not a cryptocurrency, a replacement for TCP/IP, or a production operating-system kernel.

The core design criterion is **exit-completeness**: given an authentic pinned object anchor, a complete export, the public protocol and a separately held authorized key, a second conforming implementation can validate the object's history, reconstruct its authority and state, and produce a valid new transition without requiring the original implementation or its service.

The core profile is deliberately tiny. It has no production network protocol, blockchain, token, mining, consensus service, confidential-data support, or production security assurance. It uses a public key/value object profile and individually signed, object-local transitions. Forks are detected when copies meet, never silently resolved. It cannot detect an unseen fork, prove the export is the newest copy, or prevent double-spending across network partitions.

## Contents
- `docs/RFC-0001.md`: normative alpha wire format and transition rules.
- `docs/RESEARCH-THESIS.md`: architectural vision, the precise claim, adoption and evaluation.
- `docs/THREAT-MODEL.md`: attack boundaries, guarantees and blockers.
- `docs/PRIOR-ART.md`: initial literature and overlap disclosure.
- `GOVERNANCE.md`: staged public-interest governance and release gates.
- `exit0/`: Python reference implementation and challenge validator.
- `js/exit0.mjs`: separate Node implementation with verification and set continuation.
- `tests/`: regression, adversarial and cross-language tests.
- `docs/VALIDATION.md`: reproducible scientific evaluation plan.
- `docs/demo-evidence/`: actual public before/after bundles and continuation receipt from the local demo; no private seeds.

## Run locally

Requires Python 3.11+, Node.js 20+ and the Python cryptography dependency (tested with Python 3.12.16, Node 24.24.0, cryptography 50.0.0).

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python demo.py
```

Produce new public evidence with ephemeral demo-only keys:

```sh
python demo.py --evidence-dir my-demo
node js/exit0.mjs verify my-demo/before.json
node js/exit0.mjs verify my-demo/after.json
```

The receipt's object ID, before-head, challenge and actor must be authenticated independently for an adversarial verification; values read from the receipt itself are only suitable for a self-consistency exercise. Use `python verify_evidence.py --help` for an explicit anchored check.

### License and research status
The published source and documentation are licensed under Apache-2.0. See [LICENSE](LICENSE). This is experimental research, not an audited production platform. The name and research claims do not establish patentability or worldwide priority.

**Do not use this alpha for financial assets, private records, safety-critical systems, authentication, or irreversible physical actions.**

## Participate
Start with [the manifesto](MANIFESTO.md), [RFC-0001](docs/RFC-0001.md), [the validation challenge](docs/VALIDATION.md), and [contribution guidance](CONTRIBUTING.md). Experimental Rust/Swift ancestry modules and bounded peer exchange are explicitly not production verifiers.

- [Experimental peer transport](docs/PEER-EXCHANGE.md) is limited to a single bounded connected-socket exchange.
- Rust and Swift modules provide typed ancestry utilities, not independent signature verification.

## Engineering evidence
- [Public engineering ledger](docs/ENGINEERING-LEDGER.md)
- [Assurance matrix](docs/ASSURANCE-MATRIX.md)
- [Public roadmap](docs/ROADMAP.md)
- Run the 256-case synthetic differential campaign: `python scripts/conformance_campaign.py`.
