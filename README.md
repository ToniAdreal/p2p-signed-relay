# p2p-signed-relay

A zero-runtime-dependency signed-message P2P relay in TypeScript (Node ≥ 20): nodes hold Ed25519 identities, messages travel as canonical signed envelopes with a timestamp window and nonce, and every relay verifies before it forwards — tampered, replayed, stale, unknown-sender, and over-rate messages are dropped and counted by reason.

Built to be read as much as run: the relay decision chain is one ordered pipeline with every rejection pinned by tests (12 tests, all passing), the clock is injectable so the time window and rate-limit math are tested by advancing fake time, and the in-process mesh transport keeps the whole system deterministic under `node --test`.

## Quickstart

```bash
npm install
npm test        # build + full test suite
npm run demo    # scripted three-node walkthrough: relay, tamper, replay, stale, rate limit
```

## How a message moves

```ts
import { createEnvelope, createIdentity, RelayNode } from "@toniadreal/p2p-signed-relay";

const a = new RelayNode(createIdentity());
const b = new RelayNode(createIdentity());
const c = new RelayNode(createIdentity());
a.connect(b);
b.connect(c); // A and C are not directly linked; B relays
a.gossipRound();
c.gossipRound(); // discovery first: A and C learn each other's keys through B

c.onMessage((env) => console.log("C received", env.payload));
a.send(createEnvelope(a.identity, { to: c.nodeId, payload: { text: "hello" } }));
// C received { text: "hello" }
```

Every envelope a node receives walks the same decision chain, in this order:

**shape → sender registration → time window → signature → replay peek → rate limit → record nonce → deliver and/or forward**

Each rejection returns a named reason (`invalid-envelope`, `unknown-sender`, `stale-timestamp`, `bad-signature`, `replay`, `rate-limited`) and increments a per-reason counter in `node.stats()`. Nothing is forwarded before its signature verifies.

## Node identity

A node identity is an Ed25519 keypair. The node id is the SHA-256 hex digest of the public key's SPKI DER encoding, so an id is a commitment to exactly one key. Registering a peer recomputes the id from the presented key and refuses mismatches: a node cannot register someone else's id under its own key.

```ts
const identity = createIdentity();
identity.nodeId;       // 64-char hex, derived from the key
peerInfoOf(identity);  // { nodeId, publicKeyDer } — the wire form peers exchange
```

## Signed envelopes

An envelope is `{ v, from, to, ts, nonce, payload, sig }`, where `to` is a node id or `null` for broadcast. The signature covers a canonical, line-oriented serialization of every other field; payloads are canonicalized as deterministic JSON (object keys sorted recursively, non-finite numbers rejected), so two payloads differing only in key order produce identical signed bytes. Tampering with the payload, recipient, timestamp, or nonce invalidates the signature, and the tests pin each of those.

## Replay protection

Accepted `(sender, nonce)` pairs are remembered for twice the timestamp acceptance window (default window ±60 s, retention 120 s). A second copy of an accepted envelope is dropped as `replay`, including copies that flood back around a mesh loop. The replay check peeks before the rate-limit check and records only on acceptance, so an envelope dropped as `rate-limited` keeps its nonce and can be retried after the sender's bucket refills — `npm run demo` shows exactly that sequence.

## Discovery: bootstrap and gossip

`bootstrap(peerInfos)` seeds the peer table from a known list. `connect(peer)` opens a bidirectional link and registers both identities. `gossipRound()` merges every linked peer's table into the local one and pushes the local table back; repeated rounds converge the whole mesh's tables even when the link graph is only a chain (A–B–C: one round each way and A knows C's key, C knows A's).

## Rate limiting

Each sender gets its own token bucket at each relay (`capacity` burst, `refillPerSecond` continuous refill, fractional tokens accrue). One sender exhausting its bucket does not affect another sender. The demo runs B with capacity 3, refill 1/s: three envelopes forward, the fourth is `rate-limited`, after 500 ms the bucket holds half a token and still rejects, at 1000 ms the same envelope retries and forwards.

## Forwarding model

Forwarding is flood-based with deduplication: an accepted envelope is handed to every linked peer except the one it arrived from and the original sender, and any node that has already accepted that `(sender, nonce)` drops further copies. Broadcasts therefore deliver exactly once per node even in a fully linked triangle, which the tests pin.

## Honest boundaries

This is a relay-topology demo, and the gaps versus production P2P stacks are deliberate and worth naming:

- **No DHT, no NAT traversal, no transport encryption.** Links here are in-process calls between `RelayNode` instances. Real stacks such as Holepunch/Hypercore solve peer discovery through a distributed hash table, punch through NATs, and encrypt the transport; none of that exists here. The signed-feed *concept* is isomorphic (append-only signed messages from a key-identified author), but the transport layer is a different problem and this repo does not pretend to solve it.
- **Flooding, not routing.** There is no shortest-path routing table; forwarding relies on flood + dedupe, which is correct but wasteful at scale.
- **Signatures authenticate origin, not truth.** A valid signature proves the holder of the sender key produced the envelope within the time window; it says nothing about whether the payload is honest.
- **State is in memory.** Peer tables, replay windows, and buckets vanish on restart, so a restarted node would accept a replay inside the time window. Production relays persist or gossip replay state.
- **No key rotation or revocation.** A compromised key can sign until peers manually deregister it.

## Development

```bash
npm test   # tsc build, then node --test over dist/test
```

TypeScript is strict (`exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`), and the only dependencies are dev-time (`typescript`, `@types/node`). Runtime code uses `node:crypto` only.
