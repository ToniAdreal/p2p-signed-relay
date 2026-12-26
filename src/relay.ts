import type { KeyObject } from "node:crypto";
import { parseEnvelope, verifyEnvelopeSignature, type SignedEnvelope } from "./envelope.js";
import { parsePeerInfo, peerInfoOf, type NodeIdentity, type PeerInfo } from "./identity.js";
import { ReplayWindow } from "./replay.js";
import { TokenBucket, type TokenBucketOptions } from "./ratelimit.js";
import { PeerReputationTracker, type PeerReputationSnapshot, type ReputationOptions } from "./reputation.js";

export type DropReason =
  | "invalid-envelope"
  | "unknown-sender"
  | "stale-timestamp"
  | "bad-signature"
  | "replay"
  | "rate-limited"
  | "quarantined";

export type ReceiveVerdict =
  | { readonly status: "delivered"; readonly envelope: SignedEnvelope }
  | { readonly status: "forwarded"; readonly envelope: SignedEnvelope; readonly forwardedTo: readonly string[] }
  | { readonly status: "delivered-and-forwarded"; readonly envelope: SignedEnvelope; readonly forwardedTo: readonly string[] }
  | { readonly status: "dropped"; readonly reason: DropReason; readonly detail?: string };

export interface RelayStats {
  delivered: number;
  forwarded: number;
  droppedInvalid: number;
  droppedUnknownSender: number;
  droppedStale: number;
  droppedBadSignature: number;
  droppedReplay: number;
  droppedRateLimited: number;
  droppedQuarantined: number;
  /** Per-peer reputation snapshots (score after decay) at stats() time. */
  reputation: PeerReputationSnapshot[];
}

export interface RelayNodeOptions {
  /** Injectable clock, milliseconds since epoch. Defaults to Date.now. */
  readonly now?: () => number;
  /** Envelopes whose ts differs from local time by more than this are dropped as stale. Default 60_000. */
  readonly maxSkewMs?: number;
  /** Per-sender token bucket. Default capacity 20, refill 5/s. */
  readonly rateLimit?: TokenBucketOptions;
  /** Peer reputation and quarantine tuning. Defaults: see PeerReputationTracker. */
  readonly reputation?: ReputationOptions;
}

interface KnownPeer {
  readonly info: PeerInfo;
  readonly publicKey: KeyObject;
}

type MessageHandler = (envelope: SignedEnvelope) => void;

/**
 * One relay node. Transport here is in-process links between RelayNode
 * instances (a testable mesh); the decision logic — shape, sender
 * registration, time window, signature, replay, rate limit, then
 * deliver/forward — is transport-independent and is the point of the demo.
 *
 * Forwarding is flood-based with (sender, nonce) deduplication: a node
 * forwards an accepted envelope to every linked peer except the one it
 * arrived from, and drops any copy it has already accepted. That is
 * honest relay flooding, not shortest-path routing; see the README for
 * how this differs from DHT-based P2P stacks.
 */
export class RelayNode {
  readonly identity: NodeIdentity;
  readonly #now: () => number;
  readonly #maxSkewMs: number;
  readonly #rateLimitOptions: TokenBucketOptions;
  readonly #peers = new Map<string, KnownPeer>();
  readonly #links = new Map<string, RelayNode>();
  readonly #buckets = new Map<string, TokenBucket>();
  readonly #replay: ReplayWindow;
  readonly #reputation: PeerReputationTracker;
  /** How each accepted (sender, nonce) first arrived, for replay attribution. */
  readonly #acceptedVia = new Map<string, { via: string | undefined; ts: number }>();
  readonly #handlers: MessageHandler[] = [];
  readonly #stats: Omit<RelayStats, "reputation"> = {
    delivered: 0,
    forwarded: 0,
    droppedInvalid: 0,
    droppedUnknownSender: 0,
    droppedStale: 0,
    droppedBadSignature: 0,
    droppedReplay: 0,
    droppedRateLimited: 0,
    droppedQuarantined: 0,
  };

  constructor(identity: NodeIdentity, options: RelayNodeOptions = {}) {
    this.identity = identity;
    this.#now = options.now ?? Date.now;
    this.#maxSkewMs = options.maxSkewMs ?? 60_000;
    if (!Number.isFinite(this.#maxSkewMs) || this.#maxSkewMs <= 0) throw new RangeError("maxSkewMs must be a positive finite number");
    this.#rateLimitOptions = options.rateLimit ?? { capacity: 20, refillPerSecond: 5 };
    // Nonces are remembered for twice the acceptance window, so an envelope
    // replayed at the last acceptable instant is still recognized.
    this.#replay = new ReplayWindow(this.#maxSkewMs * 2);
    this.#reputation = new PeerReputationTracker(options.reputation ?? {});
  }

  get nodeId(): string {
    return this.identity.nodeId;
  }

  get info(): PeerInfo {
    return peerInfoOf(this.identity);
  }

  onMessage(handler: MessageHandler): void {
    this.#handlers.push(handler);
  }

  stats(): RelayStats {
    return { ...this.#stats, reputation: this.#reputation.snapshots(this.#now()) };
  }

  /** Reputation snapshot for one peer, or undefined when it has no history here. */
  reputationOf(peerId: string): PeerReputationSnapshot | undefined {
    return this.#reputation.snapshot(peerId, this.#now());
  }

  /** Peer ids this node can verify signatures for (registered, not necessarily linked). */
  knownPeerIds(): string[] {
    return [...this.#peers.keys()].sort();
  }

  /** Peer ids with a live in-process link. */
  linkedPeerIds(): string[] {
    return [...this.#links.keys()].sort();
  }

  /**
   * Register a peer's public identity. Registration recomputes the node
   * id from the key, so a peer cannot register someone else's id under
   * its own key. Returns false when the info fails validation.
   */
  registerPeer(info: PeerInfo): boolean {
    if (info.nodeId === this.nodeId) return false;
    const publicKey = parsePeerInfo(info);
    if (publicKey === null) return false;
    this.#peers.set(info.nodeId, { info, publicKey });
    return true;
  }

  /** Seed the peer table from a bootstrap list (discovery entry point). */
  bootstrap(peers: readonly PeerInfo[]): number {
    let registered = 0;
    for (const peer of peers) if (this.registerPeer(peer)) registered += 1;
    return registered;
  }

  /**
   * Open a bidirectional in-process link to another node. Linking also
   * registers each node's identity with the other.
   */
  connect(peer: RelayNode): void {
    if (peer.nodeId === this.nodeId) throw new Error("a node cannot link to itself");
    this.registerPeer(peer.info);
    peer.registerPeer(this.info);
    this.#links.set(peer.nodeId, peer);
    peer.#links.set(this.nodeId, this);
  }

  /**
   * One gossip round: merge every linked peer's peer table into this
   * node's table, and push this node's table back. Returns how many
   * previously unknown peers were learned. Repeated rounds converge the
   * whole mesh's tables even when the link graph is only a chain.
   */
  gossipRound(): number {
    let learned = 0;
    for (const peer of this.#links.values()) {
      for (const info of peer.#peerInfos()) {
        if (!this.#peers.has(info.nodeId) && this.registerPeer(info)) learned += 1;
      }
      for (const info of this.#peerInfos()) peer.registerPeer(info);
    }
    return learned;
  }

  #peerInfos(): PeerInfo[] {
    return [this.info, ...[...this.#peers.values()].map((p) => p.info)];
  }

  /**
   * Originate an envelope from this node: record its nonce locally (so a
   * flooded copy coming back is recognized as a replay, not redelivered),
   * deliver locally when it is a broadcast, and hand it to every linked
   * peer. Returns the ids it was handed to.
   */
  send(envelope: SignedEnvelope): string[] {
    if (envelope.from !== this.nodeId) throw new Error("a node can only originate envelopes signed by its own identity");
    this.#replay.record(envelope.from, envelope.nonce, envelope.ts);
    if (envelope.to === null || envelope.to === this.nodeId) this.#deliver(envelope);
    const handedTo: string[] = [];
    for (const peer of this.#links.values()) {
      handedTo.push(peer.nodeId);
      peer.receive(envelope, this.nodeId);
    }
    return handedTo;
  }

  /**
   * The relay decision chain, in order: shape → quarantine → sender
   * registration → time window → signature → replay peek → rate limit →
   * record nonce → deliver and/or forward. Every rejection is counted by
   * reason and, where attribution is sound, docked against peer
   * reputation; nothing is forwarded before its signature verifies.
   *
   * Attribution: unauthenticated drops (bad signature, stale timestamp)
   * dock the peer that delivered the envelope (`viaNodeId`, falling back
   * to the claimed sender for direct delivery), never the claimed sender
   * alone — otherwise forged envelopes could frame a victim into
   * quarantine. Authenticated drops (rate limit) and accepted envelopes
   * credit/dock the verified sender. A replay is penalized only when the
   * originator itself re-delivers an envelope this node first accepted
   * directly from that originator: a duplicate arriving via a third peer,
   * or a direct copy that merely lost the flood race to a relayed copy,
   * is ordinary flood deduplication and is not penalized.
   */
  receive(candidate: unknown, viaNodeId?: string): ReceiveVerdict {
    const parsed = parseEnvelope(candidate);
    if (!parsed.ok) {
      this.#stats.droppedInvalid += 1;
      return { status: "dropped", reason: "invalid-envelope", detail: parsed.reason };
    }
    const envelope = parsed.envelope;
    const now = this.#now();
    // Quarantine is checked before any verification work: a quarantined
    // delivering peer, or a quarantined claimed sender, is dropped by name
    // and the attempt neither extends the cooldown nor docks more score.
    if ((viaNodeId !== undefined && this.#reputation.isQuarantined(viaNodeId, now)) || this.#reputation.isQuarantined(envelope.from, now)) {
      this.#stats.droppedQuarantined += 1;
      return { status: "dropped", reason: "quarantined" };
    }
    const deliverer = viaNodeId ?? envelope.from;

    const sender = envelope.from === this.nodeId ? null : this.#peers.get(envelope.from);
    if (envelope.from !== this.nodeId && sender === undefined) {
      this.#stats.droppedUnknownSender += 1;
      return { status: "dropped", reason: "unknown-sender" };
    }

    if (Math.abs(now - envelope.ts) > this.#maxSkewMs) {
      this.#stats.droppedStale += 1;
      if (deliverer !== this.nodeId) this.#reputation.recordDrop(deliverer, "stale-timestamp", now);
      return { status: "dropped", reason: "stale-timestamp" };
    }

    const senderKey = envelope.from === this.nodeId ? this.identity.publicKey : (sender as KnownPeer).publicKey;
    if (!verifyEnvelopeSignature(envelope, senderKey)) {
      this.#stats.droppedBadSignature += 1;
      if (deliverer !== this.nodeId) this.#reputation.recordDrop(deliverer, "bad-signature", now);
      return { status: "dropped", reason: "bad-signature" };
    }

    if (this.#replay.has(envelope.from, envelope.nonce, now)) {
      this.#stats.droppedReplay += 1;
      const firstVia = this.#acceptedVia.get(`${envelope.from}:${envelope.nonce}`)?.via;
      if (envelope.from !== this.nodeId && viaNodeId === envelope.from && firstVia === envelope.from) {
        this.#reputation.recordDrop(envelope.from, "replay", now);
      }
      return { status: "dropped", reason: "replay" };
    }

    if (!this.#bucketFor(envelope.from, now).tryConsume(now)) {
      this.#stats.droppedRateLimited += 1;
      if (envelope.from !== this.nodeId) this.#reputation.recordDrop(envelope.from, "rate-limited", now);
      return { status: "dropped", reason: "rate-limited" };
    }
    this.#replay.record(envelope.from, envelope.nonce, envelope.ts);
    this.#acceptedVia.set(`${envelope.from}:${envelope.nonce}`, { via: viaNodeId, ts: envelope.ts });
    for (const [key, entry] of this.#acceptedVia) {
      if (now - entry.ts > this.#maxSkewMs * 2) this.#acceptedVia.delete(key);
    }
    if (envelope.from !== this.nodeId) this.#reputation.recordAccepted(envelope.from, now);

    const forMe = envelope.to === null || envelope.to === this.nodeId;
    if (forMe) this.#deliver(envelope);

    const shouldForward = envelope.to === null || envelope.to !== this.nodeId;
    const forwardedTo: string[] = [];
    if (shouldForward) {
      for (const peer of this.#links.values()) {
        if (peer.nodeId === viaNodeId || peer.nodeId === envelope.from) continue;
        forwardedTo.push(peer.nodeId);
        peer.receive(envelope, this.nodeId);
      }
      if (forwardedTo.length > 0) this.#stats.forwarded += 1;
    }

    if (forMe && forwardedTo.length > 0) return { status: "delivered-and-forwarded", envelope, forwardedTo };
    if (forMe) return { status: "delivered", envelope };
    return { status: "forwarded", envelope, forwardedTo };
  }

  #deliver(envelope: SignedEnvelope): void {
    this.#stats.delivered += 1;
    for (const handler of this.#handlers) handler(envelope);
  }

  #bucketFor(senderId: string, now: number): TokenBucket {
    let bucket = this.#buckets.get(senderId);
    if (bucket === undefined) {
      bucket = new TokenBucket(this.#rateLimitOptions, now);
      this.#buckets.set(senderId, bucket);
    }
    return bucket;
  }
}
