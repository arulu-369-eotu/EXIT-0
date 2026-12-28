# Open scientific validation challenge

## Hypothesis
For the restricted public-data profile, an independently implemented verifier can reconstruct a complete exported state and accept an authorized extension from a distinct implementation, given independently authenticated object ID/head, an authorized key, and a fresh challenge. This is a testable property, not a proof of unlimited longevity.

## Protocol
1. Register an exact specification revision and implementation commit; identify implementer and dependency versions.
2. Choose fresh public-only objects and keys isolated from real identities. Keep private keys separate. Record trusted object identity/head out of band.
3. Prepare a complete export. Shut down or block access to the original service in a controlled laboratory; document what was actually removed and how isolation was checked.
4. Give an independently developed implementation the export and a legitimate successor key. Challenge it with fresh random bytes under the specified profile. Validate the resulting extension without trusting the original provider.
5. Test tampering, wrong identity, wrong head, rollback and stale authorization, forks and withheld data. Treat inability to detect unseen forks as an explicitly recorded limitation.
6. Publish reproducible public inputs, outputs, commands, toolchain versions, and unsuccessful cases. Do not publish keys or restricted data.
7. Compare the same application workflow with local-first, content-addressed, event-stream and capability-based alternatives; report when they satisfy the same property.

## Measures
- Correct acceptance / rejection rates by case, plus raw counts and confidence intervals when sampling.
- Time to first valid continuation; exported bytes; independent implementation effort.
- Provider dependencies documented before/after; measurements of isolation and recovery.
- False acceptance of rollback, wrong authority or unrelated object; conflict treatment and unresolved guarantees.

To contribute an independent implementation or replication, use the public issue tracker. The repository's own two language implementations and local demo are not independent third-party validation. No worldwide priority or superiority claim is made.

## Same-team differential campaign
The repository includes `python scripts/conformance_campaign.py`, a deterministic synthetic comparison of Python and Node acceptance decisions and complete accepted state views. Passing this campaign supports internal conformance only; it is not independent-team or scientific validation.
