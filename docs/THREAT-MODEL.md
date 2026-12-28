# Threat model and honest limitations
## Demonstrated in the alpha
Tampering, malformed canonical encoding, duplicate keys, unauthorized signers, overbroad field changes, invalid grant administration, revoked permission on the observed branch, wrong object/parent/sequence, replay within a history, and unknown mandatory fields/versions are rejected in tested cases. Separate known histories can be compared for divergent ancestry.

## Not solved
| Risk | Consequence | Required next gate |
|---|---|---|
| Unseen fork / stale export | A locally valid history may not be latest; revocation on another branch is unknown | Gossip and authenticated checkpoints with explicit partition and witness model |
| Key theft | Valid signed abuse by compromised principal | Secure hardware, rotation/recovery profile, incident response |
| Lost owner key | Owner management unavailable | Threshold recovery and tested human recovery ceremony |
| Data loss/unavailability | No continuation if bytes unavailable | Replication policies, checksummed backup, retrieval & disaster drills |
| Lack of confidentiality | Every bundle exposes its state and actors; deletion after export is impossible | Purpose-specific encryption, metadata privacy, retention design |
| Non-PQC signatures | Long-term forgery risks once relevant quantum capability exists | Reviewed versioned crypto migration, hybrid/PQC profile and transition rules |
| Exclusive transactions | Conflicting branches can both contain individually valid operations | Explicit external consensus/quorum/escrow settlement; do not allow offline global finality claim |
| Arbitrary effect or agent failure | A valid signature is not truth, legitimacy or safe execution | Separate authorization for effects, sandboxing, independent checks, human controls |
| Canonical/parser mismatch | Interoperability/security defects across runtimes | Cross-language fuzzing, parser differential checks, standard format review |
| Resource exhaustion | Malicious data costs RAM/CPU | Streaming bounded decoding, rate limits and adversarial load testing |
| Dependency compromise | Cryptographic libraries/runtimes may be vulnerable | Lock/build provenance, SBOM, audited versions, signed release |
| Malicious original service | Omission or substitution | Owner-controlled pinned anchors and transparent custody; no claim completeness outside exported evidence |

No outside platform disappears in the demonstration. Only local cross-process continuation is tested. No network isolation exercise, peer discovery, storage durability, formal proof, third-party code audit, independent implementation team, penetration test, cryptographic implementation audit, deployment certification or financial safety verification was conducted.

Data and signing keys in demo are ephemeral; test keys are fixed public fixtures. Do not use those keys outside tests. The code uses vetted cryptographic APIs rather than custom primitives but has not been externally audited. The public-data alpha is suitable only for research.
