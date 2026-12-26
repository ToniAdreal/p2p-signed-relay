import { createEnvelope } from "./envelope.js";
import { createIdentity } from "./identity.js";
import { RelayNode } from "./relay.js";

// Three-node chain A - B - C. A and C are not directly linked; B relays.
// A fake clock keeps the rate-limit sequence exact and reproducible.
let now = 1_700_000_000_000;
const clock = (): number => now;

const a = new RelayNode(createIdentity(), { now: clock });
// B's quarantine threshold is lowered for the demo so the rate-limit retry
// sequence below stays visible before reputation quarantine kicks in.
const b = new RelayNode(createIdentity(), { now: clock, rateLimit: { capacity: 3, refillPerSecond: 1 }, reputation: { quarantineThreshold: 40 } });
const c = new RelayNode(createIdentity(), { now: clock });
a.connect(b);
b.connect(c);

const short = (id: string): string => id.slice(0, 8);
console.log(`nodes: A=${short(a.nodeId)} B=${short(b.nodeId)} C=${short(c.nodeId)} (links: A-B, B-C)`);

console.log(`gossip: A learns ${a.gossipRound()} peer(s), C learns ${c.gossipRound()} peer(s)`);
console.log(`A knows: ${a.knownPeerIds().map(short).join(", ")} | C knows: ${c.knownPeerIds().map(short).join(", ")}`);

const received: string[] = [];
c.onMessage((env) => received.push(JSON.stringify(env.payload)));

const hello = createEnvelope(a.identity, { to: c.nodeId, payload: { text: "hello via relay" }, ts: now, nonce: "demo-1" });
a.send(hello);
console.log(`A -> C directed: C received ${received.join(" ")} (B stats: ${JSON.stringify(b.stats())})`);

const tampered = { ...createEnvelope(a.identity, { to: c.nodeId, payload: { text: "original" }, ts: now, nonce: "demo-2" }), payload: { text: "forged" } };
console.log(`tampered payload at B: ${JSON.stringify(b.receive(tampered, a.nodeId))}`);

console.log(`replay of demo-1 at B: ${JSON.stringify(b.receive(hello, a.nodeId))}`);

const stale = createEnvelope(a.identity, { to: c.nodeId, payload: { text: "old" }, ts: now - 120_000, nonce: "demo-3" });
console.log(`stale envelope at B: ${JSON.stringify(b.receive(stale, a.nodeId))}`);

// B's bucket for A: capacity 3. One token was spent by demo-1's forward.
// Two more valid envelopes pass, the next is rate-limited, and after the
// clock advances one second the same envelope is accepted on retry.
for (const n of [4, 5, 6]) {
  const env = createEnvelope(a.identity, { to: c.nodeId, payload: { n }, ts: now, nonce: `demo-${n}` });
  console.log(`burst demo-${n} at B: ${b.receive(env, a.nodeId).status}`);
}
const limited = createEnvelope(a.identity, { to: c.nodeId, payload: { n: 7 }, ts: now, nonce: "demo-7" });
console.log(`burst demo-7 at B: ${JSON.stringify(b.receive(limited, a.nodeId))}`);
now += 1000;
console.log(`demo-7 retried after 1s: ${b.receive(limited, a.nodeId).status}`);

// The tamper, replay, stale, and rate-limit drops above docked A's score
// at B. One more forgery pushes it below the threshold and quarantines A:
// even valid mail is dropped by name until the cooldown expires.
console.log(`A reputation at B: ${JSON.stringify(b.reputationOf(a.nodeId))}`);
const forged = { ...createEnvelope(a.identity, { to: c.nodeId, payload: { n: 8 }, ts: now, nonce: "demo-8" }), payload: { n: 8000 } };
console.log(`another forgery at B: ${JSON.stringify(b.receive(forged, a.nodeId))}`);
const valid = createEnvelope(a.identity, { to: c.nodeId, payload: { n: 9 }, ts: now, nonce: "demo-9" });
console.log(`valid envelope while quarantined: ${JSON.stringify(b.receive(valid, a.nodeId))}`);
now += 60_000;
const afterCooldown = createEnvelope(a.identity, { to: c.nodeId, payload: { n: 10 }, ts: now, nonce: "demo-10" });
console.log(`valid envelope after cooldown: ${b.receive(afterCooldown, a.nodeId).status} (A reputation: ${JSON.stringify(b.reputationOf(a.nodeId))})`);

console.log(`final B stats: ${JSON.stringify(b.stats())}`);
console.log(`C received payloads: ${received.join(" | ")}`);
