# Public engineering roadmap

The project advances through evidence gates. Milestones are objectives, not completion estimates or promises.

| Gate | Deliverable | Acceptance |
|---|---|---|
| G0: founding profile | Versioned portable public-data object, two runnable clients, test vectors | Repeatable valid continuation and negative rejection |
| G1: maintenance | Differential corpus, bounded transport behavior, traceable evidence | No acceptance/view divergence in stated corpus; regression suite green |
| G2: independent replication | Separate teams implement published profile and comparative experiments | Reproducible results and documented counterexamples from outside project |
| G3: native verifier | Complete Rust canonical parser, signature and authority verification | Cross-runtime wire and semantic conformance; reviewed parser bounds |
| G4: native SDK | Swift API with independent verification and interoperable vectors | macOS/iOS qualification against stated profile, not just ancestry tests |
| G5: transport experiment | Multi-machine, synthetic-data continuity after controlled provider loss | Documented isolation, fault injection, recovery measures and observed conflicts |
| G6: review | Cryptographic, privacy, resilience, and application-specific assessment | Independent review and explicit unresolved limitations |

No gate authorizes production use, an external financial/physical effect, or a claim of universal novelty. New security semantics require a reviewed RFC and versioned compatibility contract.
