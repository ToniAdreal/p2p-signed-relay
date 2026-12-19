# Changelog

## 0.1.0

- Initial release: Ed25519 node identities with node ids derived as the SHA-256 of the SPKI public key, and peer registration that recomputes the id from the presented key.
- Canonical signed envelopes (deterministic JSON payloads, line-oriented signing bytes, key-order-invariant signatures) with structural validation of untrusted candidates.
- Relay decision chain in fixed order: shape, sender registration, timestamp window (±60 s default), signature, replay peek, per-sender token-bucket rate limit, nonce recording, deliver/forward — every rejection counted by reason.
- Replay window keyed by (sender, nonce) with retention at twice the acceptance window; rate-limited envelopes keep their nonce for clean retries.
- Peer discovery via bootstrap lists, bidirectional links, and gossip rounds that converge peer tables across chain topologies.
- Flood forwarding with (sender, nonce) deduplication: broadcasts deliver exactly once per node in a triangle mesh.
- Scripted three-node demo (`npm run demo`) and 12 tests.
