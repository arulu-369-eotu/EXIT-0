# EXIT/0 public engineering ledger

This is an evidence and decision record for the public alpha, not an archive of unpublished research. Record corrections rather than silently rewriting historical milestones.

## Founding chronology
| Reference | Event | Evidence |
|---|---|---|
| F-001 | Apache-2.0 licensing established, 2026-12-28 | Git commit `1cea2ff9eed80d5f2987ccc02499cc87b6961650` |
| F-002 | Public 0.1 research alpha committed | `c4ecbe2c485632f88b95a9683029f21d7a38ced1` |
| F-003 | Founding tree read back against verified source | All 44 files matched exact contents |
| F-004 | First remote conformance workflow | Run `52368613646`: reference and native Rust jobs succeeded; Swift was queued at recorded review |
| F-005 | Independent replication invitation | Public issue #1; no outside result asserted |
| F-006 | Public maintenance candidate | Absolute transport I/O deadline; deterministic differential campaign; no wire-profile change |

## Decision record
| ID | Adopted decision | Rationale and limit |
|---|---|---|
| D-001 | Portable signed objects, pinned identity and head | Distinguish authentic continuity from possession of a self-consistent export |
| D-002 | No mandatory currency or universal ledger | Object-local authorization is different from globally exclusive settlement |
| D-003 | Quarantine observed branches | Never manufacture finality from an unknown or conflicting head |
| D-004 | Public-data-only alpha | Privacy, identity recovery, rotation, storage durability, and production network security require separate reviewed profiles |
| D-005 | Separate Python and Node implementations | Cross-runtime comparison detects discrepancies, but common-team authorship is not outside validation |
| D-006 | Rust/Swift structural ancestry only | Never misrepresent typed IDs as cryptographically authenticated histories |
| D-007 | One monotonic I/O budget for a peer exchange | Prevent slow progress from indefinitely renewing individual socket timeouts; does not bound arbitrary CPU work |
| D-008 | Evidence reported by claim and test scope | Test count, implementation comparison, independent review and production qualification are separate claims |

## Change discipline
Each protocol change should have a normative-specification diff, acceptance criteria, negative vectors, a threat-model delta, cross-implementation evidence, version/compatibility notes, and a clear rollback strategy. The historical founding commit remains identifiable. No major protocol evolution is implied by a maintenance patch.
