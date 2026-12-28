# Experimental peer exchange (local transport prototype)

A connected socket carries a single request and response, each framed as a four-byte big-endian length followed by the canonical bundle bytes. Both peers validate their local and received bundles against an out-of-band pinned object ID, compare verified ancestry and accept an observed strict extension only. Observed older histories do not roll back local state; observed divergences return a quarantine decision.

The prototype has no discovery, encryption, authenticated remote channel, public TCP listener, witness quorum, global freshness, durable persistence, or automatic fork resolution. The tests use local socket pairs. It must not be used on confidential data or exposed as a public network service. An adversary can withhold valid updates and present stale histories. The caller must persist appropriate trusted anchors and separately preserve conflicting evidence. Transport admission and real multi-machine partition/recovery experiments are subsequent research.

A maintenance correction establishes one monotonic I/O deadline for the complete exchange. Incremental reads do not replenish it. This bounds transport waits, not arbitrary CPU validation or deployment-level resource use.
