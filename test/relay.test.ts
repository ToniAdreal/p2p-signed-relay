import assert from "node:assert/strict";
import { test } from "node:test";
import {
  canonicalEnvelopeBytes,
  canonicalJson,
  createEnvelope,
  createIdentity,
  nodeIdForPublicKeyDer,
  parsePeerInfo,
  peerInfoOf,
  RelayNode,
  ReplayWindow,
  TokenBucket,
  verifyEnvelopeSignature,
  type SignedEnvelope,
} from "../src/index.js";

const T0 = 1_700_000_000_000;

function makeClock(start = T0): { now: () => number; advance: (ms: number) => void } {
  let current = start;
  return { now: () => current, advance: (ms: number) => { current += ms; } };
}

function chain(clock: { now: () => number }, bOptions: { rateLimit?: { capacity: number; refillPerSecond: number } } = {}): { a: RelayNode; b: RelayNode; c: RelayNode } {
  const a = new RelayNode(createIdentity(), { now: clock.now });
  const b = new RelayNode(createIdentity(), { now: clock.now, ...(bOptions.rateLimit ? { rateLimit: bOptions.rateLimit } : {}) });
  const c = new RelayNode(createIdentity(), { now: clock.now });
  a.connect(b);
  b.connect(c);
  // Discovery before messaging: gossip teaches A and C each other's keys,
  // otherwise C would (correctly) drop A's envelopes as unknown-sender.
  a.gossipRound();
  c.gossipRound();
  return { a, b, c };
}

test("identity: node id is the SHA-256 of the public key and round-trips through PeerInfo", () => {
  const identity = createIdentity();
  assert.equal(identity.nodeId, nodeIdForPublicKeyDer(identity.publicKeyDer));
  assert.match(identity.nodeId, /^[0-9a-f]{64}$/);
  const parsed = parsePeerInfo(peerInfoOf(identity));
  assert.notEqual(parsed, null);
  // A claimed id that does not match the key is rejected.
  assert.equal(parsePeerInfo({ nodeId: "0".repeat(64), publicKeyDer: identity.publicKeyDer }), null);
  // Garbage key material is rejected, not thrown.
  assert.equal(parsePeerInfo({ nodeId: identity.nodeId, publicKeyDer: Buffer.from("nope").toString("base64") }), null);
});

test("envelope: canonical bytes are key-order invariant and signatures verify only for the signer", () => {
  const alice = createIdentity();
  const mallory = createIdentity();
  const env = createEnvelope(alice, { to: null, payload: { b: 1, a: { d: 4, c: 3 } }, ts: T0, nonce: "n1" });
  const reordered: SignedEnvelope = { ...env, payload: { a: { c: 3, d: 4 }, b: 1 } };
  assert.deepEqual(canonicalEnvelopeBytes(reordered), canonicalEnvelopeBytes(env));
  assert.equal(verifyEnvelopeSignature(reordered, alice.publicKey), true);
  assert.equal(verifyEnvelopeSignature(env, mallory.publicKey), false);
  assert.equal(canonicalJson({ z: [1, { y: 2, x: 1 }] }), '{"z":[1,{"x":1,"y":2}]}');
  assert.throws(() => canonicalJson({ bad: Number.NaN }), TypeError);
});

test("mesh: a directed envelope reaches C through relay B, intact", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const received: SignedEnvelope[] = [];
  c.onMessage((env) => received.push(env));
  const env = createEnvelope(a.identity, { to: c.nodeId, payload: { text: "hello", n: 42 }, ts: T0, nonce: "m1" });
  a.send(env);
  assert.equal(received.length, 1);
  assert.deepEqual(received[0]?.payload, { text: "hello", n: 42 });
  assert.equal(b.stats().forwarded, 1);
  assert.equal(b.stats().delivered, 0); // B relayed, it was not the recipient
  assert.equal(c.stats().delivered, 1);
});

test("mesh: broadcast delivers exactly once per node in a triangle (flood dedupe)", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  a.connect(c); // triangle: every node linked to both others
  const counts = new Map<string, number>();
  for (const node of [a, b, c]) node.onMessage(() => counts.set(node.nodeId, (counts.get(node.nodeId) ?? 0) + 1));
  a.send(createEnvelope(a.identity, { to: null, payload: { text: "all" }, ts: T0, nonce: "bc1" }));
  assert.equal(counts.get(a.nodeId), 1);
  assert.equal(counts.get(b.nodeId), 1);
  assert.equal(counts.get(c.nodeId), 1);
  // A flooded second copy reached a node that had already accepted the
  // envelope and was recognized as a replay, not redelivered. (Forwarding
  // excludes the original sender, so the duplicate lands on a peer.)
  const totalReplayDrops = a.stats().droppedReplay + b.stats().droppedReplay + c.stats().droppedReplay;
  assert.ok(totalReplayDrops >= 1, `expected >=1 replay drop across the mesh, got ${totalReplayDrops}`);
});

test("relay drops a tampered payload and a tampered signature, counting both", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const received: SignedEnvelope[] = [];
  c.onMessage((env) => received.push(env));
  const good = createEnvelope(a.identity, { to: c.nodeId, payload: { amount: 10 }, ts: T0, nonce: "t1" });
  const forgedPayload = { ...good, payload: { amount: 10000 } };
  assert.deepEqual(b.receive(forgedPayload, a.nodeId), { status: "dropped", reason: "bad-signature" });
  const forgedSig = { ...good, nonce: "t2", sig: Buffer.alloc(64, 7).toString("base64url") };
  assert.deepEqual(b.receive(forgedSig, a.nodeId), { status: "dropped", reason: "bad-signature" });
  // Recipient tampering is covered by the signature too.
  const forgedTo = { ...good, nonce: "t3", to: b.nodeId };
  assert.deepEqual(b.receive(forgedTo, a.nodeId), { status: "dropped", reason: "bad-signature" });
  assert.equal(received.length, 0);
  assert.equal(b.stats().droppedBadSignature, 3);
  assert.equal(b.stats().forwarded, 0);
});

test("relay drops replays: the same envelope is accepted once, then rejected by nonce", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const received: SignedEnvelope[] = [];
  c.onMessage((env) => received.push(env));
  const env = createEnvelope(a.identity, { to: c.nodeId, payload: "once", ts: T0, nonce: "r1" });
  assert.equal(b.receive(env, a.nodeId).status, "forwarded");
  assert.deepEqual(b.receive(env, a.nodeId), { status: "dropped", reason: "replay" });
  assert.equal(received.length, 1);
  assert.equal(b.stats().droppedReplay, 1);
  // A fresh nonce from the same sender is not a replay.
  const fresh = createEnvelope(a.identity, { to: c.nodeId, payload: "twice", ts: T0, nonce: "r2" });
  assert.equal(b.receive(fresh, a.nodeId).status, "forwarded");
});

test("relay rejects unknown senders and malformed envelopes without forwarding", () => {
  const clock = makeClock();
  const { b, c } = chain(clock);
  const stranger = createIdentity();
  const env = createEnvelope(stranger, { to: c.nodeId, payload: "hi", ts: T0, nonce: "u1" });
  assert.deepEqual(b.receive(env), { status: "dropped", reason: "unknown-sender" });
  assert.equal(b.stats().droppedUnknownSender, 1);
  assert.equal(b.receive(null).status, "dropped");
  assert.equal(b.receive({ v: 2 }).status, "dropped");
  assert.equal(b.receive({ ...env, nonce: "" }).status, "dropped");
  assert.equal(b.stats().droppedInvalid, 3);
  assert.equal(b.stats().forwarded, 0);
  // Registering the stranger makes the same envelope acceptable (fresh nonce).
  assert.equal(b.registerPeer(peerInfoOf(stranger)), true);
  assert.equal(b.receive(env).status, "forwarded");
  // A spoofed registration (someone else's id, stranger's key) is refused.
  assert.equal(b.registerPeer({ nodeId: c.nodeId, publicKeyDer: stranger.publicKeyDer }), false);
});

test("relay drops stale and far-future timestamps outside the skew window", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const old = createEnvelope(a.identity, { to: c.nodeId, payload: 1, ts: T0 - 60_001, nonce: "s1" });
  assert.deepEqual(b.receive(old, a.nodeId), { status: "dropped", reason: "stale-timestamp" });
  const future = createEnvelope(a.identity, { to: c.nodeId, payload: 2, ts: T0 + 60_001, nonce: "s2" });
  assert.deepEqual(b.receive(future, a.nodeId), { status: "dropped", reason: "stale-timestamp" });
  const edge = createEnvelope(a.identity, { to: c.nodeId, payload: 3, ts: T0 - 60_000, nonce: "s3" });
  assert.equal(b.receive(edge, a.nodeId).status, "forwarded"); // exactly at the window edge still passes
  assert.equal(b.stats().droppedStale, 2);
});

test("gossip converges peer tables across a chain, and bootstrap seeds discovery", () => {
  const clock = makeClock();
  // Built by hand without the helper's gossip: this test pins the pre-gossip state.
  const a = new RelayNode(createIdentity(), { now: clock.now });
  const b = new RelayNode(createIdentity(), { now: clock.now });
  const c = new RelayNode(createIdentity(), { now: clock.now });
  a.connect(b);
  b.connect(c);
  assert.deepEqual(a.knownPeerIds(), [b.nodeId]);
  assert.deepEqual(c.knownPeerIds(), [b.nodeId]);
  assert.equal(a.gossipRound(), 1); // A learns C through B's table
  assert.equal(c.gossipRound(), 1); // C learns A through B's table
  assert.deepEqual(a.knownPeerIds(), [b.nodeId, c.nodeId].sort());
  assert.deepEqual(c.knownPeerIds(), [a.nodeId, b.nodeId].sort());
  assert.equal(a.gossipRound(), 0); // converged: nothing new to learn

  const d = new RelayNode(createIdentity(), { now: clock.now });
  assert.equal(d.bootstrap([a.info, b.info]), 2);
  assert.deepEqual(d.knownPeerIds(), [a.nodeId, b.nodeId].sort());
  // After gossip through a link, D learns C as well.
  d.connect(a);
  d.gossipRound();
  assert.ok(d.knownPeerIds().includes(c.nodeId));
});

test("per-sender rate limit: burst is capped, refill is exact, limited envelopes may retry", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock, { rateLimit: { capacity: 3, refillPerSecond: 1 } });
  const received: unknown[] = [];
  c.onMessage((env) => received.push(env.payload));
  const mk = (n: number): SignedEnvelope => createEnvelope(a.identity, { to: c.nodeId, payload: n, ts: clock.now(), nonce: `rl${n}` });
  assert.equal(b.receive(mk(1), a.nodeId).status, "forwarded");
  assert.equal(b.receive(mk(2), a.nodeId).status, "forwarded");
  assert.equal(b.receive(mk(3), a.nodeId).status, "forwarded");
  const limited = mk(4);
  assert.deepEqual(b.receive(limited, a.nodeId), { status: "dropped", reason: "rate-limited" });
  clock.advance(500); // half a token: still limited
  assert.deepEqual(b.receive(limited, a.nodeId), { status: "dropped", reason: "rate-limited" });
  clock.advance(500); // one full token accrued
  assert.equal(b.receive(limited, a.nodeId).status, "forwarded"); // same envelope retries cleanly: its nonce was not burned
  assert.deepEqual(received, [1, 2, 3, 4]);
  assert.equal(b.stats().droppedRateLimited, 2);
  // Another sender has its own bucket and is unaffected by A's exhaustion.
  const other = createIdentity();
  b.registerPeer(peerInfoOf(other));
  const otherEnv = createEnvelope(other, { to: c.nodeId, payload: "other", ts: clock.now(), nonce: "o1" });
  assert.equal(b.receive(otherEnv).status, "forwarded");
});

test("token bucket and replay window units: fractional refill and retention pruning", () => {
  const bucket = new TokenBucket({ capacity: 2, refillPerSecond: 2 }, T0);
  assert.equal(bucket.tryConsume(T0), true);
  assert.equal(bucket.tryConsume(T0), true);
  assert.equal(bucket.tryConsume(T0), false);
  assert.equal(bucket.available(T0 + 250), 0.5);
  assert.equal(bucket.tryConsume(T0 + 500), true);

  const window = new ReplayWindow(1000);
  assert.equal(window.has("alice", "n", T0), false);
  window.record("alice", "n", T0);
  assert.equal(window.has("alice", "n", T0 + 500), true);
  assert.equal(window.has("bob", "n", T0 + 500), false); // nonces are per-sender
  assert.equal(window.has("alice", "n", T0 + 1001), false); // pruned after retention
});

test("a node refuses to originate another identity's envelope", () => {
  const clock = makeClock();
  const { a, b } = chain(clock);
  const foreign = createEnvelope(b.identity, { to: null, payload: 1, ts: T0, nonce: "f1" });
  assert.throws(() => a.send(foreign), /own identity/);
});

test("reputation: forged signatures accumulate into quarantine, then valid mail is dropped by name", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const good = createEnvelope(a.identity, { to: c.nodeId, payload: 1, ts: T0, nonce: "q0" });
  // Two forgeries dock 25 each: score 50 is not below the threshold yet.
  for (const n of ["q1", "q2"]) {
    assert.deepEqual(b.receive({ ...good, nonce: n, payload: 999 }, a.nodeId), { status: "dropped", reason: "bad-signature" });
  }
  assert.equal(b.reputationOf(a.nodeId)?.score, 50);
  assert.equal(b.reputationOf(a.nodeId)?.quarantined, false);
  // The third forgery crosses below 50 and quarantines A at B.
  assert.deepEqual(b.receive({ ...good, nonce: "q3", payload: 999 }, a.nodeId), { status: "dropped", reason: "bad-signature" });
  const snapshot = b.reputationOf(a.nodeId);
  assert.equal(snapshot?.score, 25);
  assert.equal(snapshot?.quarantined, true);
  assert.equal(snapshot?.quarantineUntil, T0 + 60_000);
  assert.equal(snapshot?.dropsByReason["bad-signature"], 3);
  // Even a perfectly valid envelope from A is now dropped as quarantined,
  // and knocking does not extend the cooldown or dock further score.
  assert.deepEqual(b.receive(good, a.nodeId), { status: "dropped", reason: "quarantined" });
  clock.advance(30_000);
  assert.deepEqual(b.receive(good, a.nodeId), { status: "dropped", reason: "quarantined" });
  assert.equal(b.reputationOf(a.nodeId)?.quarantineUntil, T0 + 60_000);
  assert.equal(b.stats().droppedQuarantined, 2);
  // Quarantine is B's local judgement: C never saw the forgeries and still
  // accepts A directly.
  const direct = createEnvelope(a.identity, { to: c.nodeId, payload: 2, ts: clock.now(), nonce: "q4" });
  assert.equal(c.receive(direct, a.nodeId).status, "delivered");
});

test("reputation: quarantine expires, peer returns at the floor score, legit mail earns back", () => {
  const clock = makeClock();
  const a = new RelayNode(createIdentity(), { now: clock.now });
  const b = new RelayNode(createIdentity(), { now: clock.now, reputation: { quarantineMs: 10_000, decayPerSecond: 0 } });
  a.connect(b);
  const good = createEnvelope(a.identity, { to: b.nodeId, payload: 1, ts: T0, nonce: "e0" });
  for (const n of ["e1", "e2", "e3"]) b.receive({ ...good, nonce: n, payload: 9 }, a.nodeId);
  assert.equal(b.reputationOf(a.nodeId)?.quarantined, true);
  clock.advance(9_999);
  assert.deepEqual(b.receive(good, a.nodeId), { status: "dropped", reason: "quarantined" });
  clock.advance(1); // cooldown over exactly at quarantineUntil
  const fresh = createEnvelope(a.identity, { to: b.nodeId, payload: 2, ts: clock.now(), nonce: "e4" });
  assert.equal(b.receive(fresh, a.nodeId).status, "delivered");
  // Returned at the floor (50, not the pre-quarantine 25), +1 for the accept.
  assert.equal(b.reputationOf(a.nodeId)?.score, 51);
  assert.equal(b.reputationOf(a.nodeId)?.quarantined, false);
  assert.equal(b.reputationOf(a.nodeId)?.accepted, 1);
});

test("reputation: one peer's quarantine does not affect another peer", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const good = createEnvelope(a.identity, { to: b.nodeId, payload: 1, ts: T0, nonce: "i0" });
  for (const n of ["i1", "i2", "i3"]) b.receive({ ...good, nonce: n, payload: 9 }, a.nodeId);
  assert.equal(b.reputationOf(a.nodeId)?.quarantined, true);
  const fromC = createEnvelope(c.identity, { to: b.nodeId, payload: "c", ts: T0, nonce: "i4" });
  assert.equal(b.receive(fromC, c.nodeId).status, "delivered");
  assert.equal(b.reputationOf(c.nodeId)?.score, 100); // capped at initial
});

test("reputation: forgeries cannot frame a victim — the delivering peer is docked, not the claimed sender", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const mallory = createIdentity();
  b.registerPeer(peerInfoOf(mallory));
  // Mallory forges envelopes claiming to be A and delivers them herself.
  const claimed = createEnvelope(a.identity, { to: c.nodeId, payload: 1, ts: T0, nonce: "fr1" });
  for (const n of ["fr1", "fr2", "fr3"]) {
    assert.deepEqual(b.receive({ ...claimed, nonce: n, payload: 999 }, mallory.nodeId), { status: "dropped", reason: "bad-signature" });
  }
  assert.equal(b.reputationOf(mallory.nodeId)?.quarantined, true);
  assert.equal(b.reputationOf(a.nodeId), undefined); // A has no history at B
  const legit = createEnvelope(a.identity, { to: c.nodeId, payload: 2, ts: T0, nonce: "fr4" });
  assert.equal(b.receive(legit, a.nodeId).status, "forwarded");
});

test("reputation: originator replay is penalized, flood-duplicate replay via a third peer is not", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  a.connect(c); // triangle: flood duplicates arrive via third peers
  a.send(createEnvelope(a.identity, { to: null, payload: "all", ts: T0, nonce: "fd1" }));
  // Nobody was docked for the dedupe drops the flood produced.
  for (const node of [a, b, c]) {
    for (const snap of node.stats().reputation) assert.equal(snap.penalizedDrops, 0);
  }
  // The originator re-delivering its own accepted envelope is penalized.
  const env = createEnvelope(a.identity, { to: c.nodeId, payload: 1, ts: T0, nonce: "fd2" });
  assert.equal(b.receive(env, a.nodeId).status, "forwarded");
  const before = b.reputationOf(a.nodeId)?.score ?? 100;
  assert.deepEqual(b.receive(env, a.nodeId), { status: "dropped", reason: "replay" });
  assert.equal(b.reputationOf(a.nodeId)?.score, before - 20);
  assert.equal(b.reputationOf(a.nodeId)?.dropsByReason.replay, 1);
});

test("reputation tracker: decay toward initial is linear and recomputable, weights are configurable", async () => {
  const { PeerReputationTracker } = await import("../src/index.js");
  const tracker = new PeerReputationTracker({ decayPerSecond: 0.1, quarantineMs: 3_600_000 });
  tracker.recordDrop("peer", "bad-signature", T0);
  tracker.recordDrop("peer", "bad-signature", T0);
  tracker.recordDrop("peer", "bad-signature", T0);
  assert.equal(tracker.snapshot("peer", T0)?.score, 25);
  // 100 s at 0.1 points/s earns back exactly 10, even inside quarantine.
  assert.equal(tracker.snapshot("peer", T0 + 100_000)?.score, 35);
  assert.equal(tracker.snapshot("peer", T0 + 100_000)?.quarantined, true);
  // Decay never overshoots the initial score.
  assert.equal(tracker.snapshot("peer", T0 + 10_000_000)?.score, 100);

  const custom = new PeerReputationTracker({ penalties: { "stale-timestamp": 60 }, decayPerSecond: 0 });
  assert.equal(custom.recordDrop("p", "stale-timestamp", T0), true); // 100-60=40 < 50
  assert.equal(custom.isQuarantined("p", T0), true);
  assert.throws(() => new PeerReputationTracker({ quarantineThreshold: 101 }), RangeError);
  assert.throws(() => new PeerReputationTracker({ penalties: { replay: -1 } }), RangeError);
});

test("reputation: stale timestamps dock lightly and stats expose snapshots", () => {
  const clock = makeClock();
  const { a, b, c } = chain(clock);
  const stale = createEnvelope(a.identity, { to: c.nodeId, payload: 1, ts: T0 - 60_001, nonce: "st1" });
  assert.deepEqual(b.receive(stale, a.nodeId), { status: "dropped", reason: "stale-timestamp" });
  assert.equal(b.reputationOf(a.nodeId)?.score, 95);
  const stats = b.stats();
  assert.equal(stats.droppedQuarantined, 0);
  assert.equal(stats.reputation.length, 1);
  assert.equal(stats.reputation[0]?.peerId, a.nodeId);
  assert.equal(stats.reputation[0]?.dropsByReason["stale-timestamp"], 1);
});
