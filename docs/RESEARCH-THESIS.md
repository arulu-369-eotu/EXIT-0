# Research thesis — the Exit-Complete Internet

## 1. Problem
The Web has evolved from linked documents to hosted applications to decentralized assets and programmable protocols. "Web4" has no universally accepted specification; in this proposal it describes internet-scale cooperation between humans, organizations, agents and machines. Digital systems must retain continuity under provider failure without assuming an unrestricted agent can act on real people, infrastructure or assets.

The ordinary export is inert: it might include bytes but exclude authority, operational semantics, authenticated state history, recovery rules, and an interoperable way to continue. A system may declare ownership while its user's meaningful next action is still dependent on the service.

## 2. Hypothesis
Treat exit-completeness as a measurable interoperability property. The fundamental unit is not an account, website, token, server, or network: it is a typed, authority-bearing, portable digital object with explicit transition rules. Its meaningful continuity may be reconstructed without the original application, under clearly stated trust and availability assumptions.

This is a proposal for a new composition and conformance target, not a claim that its constituent primitives are new. Prior art substantially overlaps. An independent literature review and comparative implementations must precede any worldwide-priority claim.

## 3. Architecture
- **Object layer:** stable genesis identity plus typed state and versioned transition semantics.
- **Authority layer:** cryptographically verifiable permissions, no ambient authority. Later profiles may add scoped expiring delegation, threshold recovery and rotation.
- **Evidence layer:** signed causal provenance, ancestry, checkpoints and independent continuation tests; external truth requires separate evidence.
- **Execution layer:** explicit object-local rules, eventually interoperable deterministic sandboxed runtimes. No untrusted portable code runs by default.
- **Transport layer:** replaceable local files, direct sync, relays, brokers or content-addressed networks. Transport does not grant authority.
- **Composition layer:** cross-object references and purpose-specific settlement adapters, whose trust and consistency requirements remain explicit.

The kernel is a user-space state-machine verifier, language-neutral wire format and runtime contract; it is not a new TCP/IP stack or operating-system kernel. A kernel-mode implementation is not required to achieve the research objective. Start as a library; add platform integrations only after protocol semantics are stable.

## 4. The exit test
Pin object and head. Export data and signed history to a new runtime, with its own legitimately delegated private key. Disable dependence on the original runtime or service. Provide a fresh challenge. Validate the new transition using the public profile. Record exact dependency inventory and environmental isolation evidence. Test rollback, unauthorized continuation, conflicting histories, lost key and unavailable data. Measure time to first valid continuation, evidence size, dependency count, accepted invalid histories, and rejected valid histories.

The prototype demonstrates a limited X2-style continuation with a separately coded Python and Node implementation that share the same specification, not two independent teams or audited production clients.

## 5. Strongest motivating use cases
- Research record: an experiment and its signed version history remain interpretable and editable after repository/provider loss, if preserved.
- AI work object: a separately authorized agent resumes a bounded task with portable state and provenance; the model remains replaceable. No agent inherits unrestricted authority.
- Community collaboration: replace a provider without forcing everyone to recreate account relationships and history; future identity, discovery, privacy and conflict mechanisms needed.
- Public infrastructure continuity: local replicas preserve non-sensitive operational records during network failures; external controls and independent safety assurance still mandatory.
- Digital assets: attest object provenance and link to external settlement systems. Never assume offline signed writes can safely finalize scarce ownership across partitions.

## 6. Minimal bootstrap
First publish a short spec, reference vectors, independent verifier and non-financial demo (once authorized and cleared). Make the standard implementation-neutral, test vector license permissive if the rights holder chooses, and design contributions easy to reproduce. Invite local-first, distributed-systems and PL researchers to implement rival clients. Prove interoperability before expanding features.

The goal is a meaningful network of substitutable tools—not a project that acquires power by trapping users.
