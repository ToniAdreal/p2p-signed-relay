/**
 * Local peer reputation with cooldown quarantine.
 *
 * A relay that only drops individual bad envelopes gives a persistently
 * misbehaving peer unlimited free attempts: forged signatures and replay
 * floods cost the attacker nothing and the relay a verification each time.
 * This tracker accumulates consequences. Drops are weighted by reason
 * (forgery and replay are expensive, a stale timestamp is cheap), accepted
 * envelopes slowly earn score back, and score decays toward the initial
 * value over time so old offences fade. When a peer's score falls below
 * the quarantine threshold the peer is quarantined for a fixed cooldown:
 * everything it delivers is dropped by name (`quarantined`) without
 * signature work, attempts during quarantine neither extend the cooldown
 * nor dock further score, and when the cooldown expires the peer returns
 * with at least the floor score rather than its pre-quarantine low.
 *
 * Attribution matters. Reputation is keyed by the peer that actually
 * delivered the envelope to this node (the immediate link peer), falling
 * back to the claimed sender only for direct, link-less delivery. Keying
 * by the claimed `from` field alone would let anyone frame a victim by
 * forging envelopes in the victim's name — the exact abuse the score is
 * meant to punish. Two drop reasons are never scored: `invalid-envelope`
 * (the shape failed, so no field is trustworthy) and `unknown-sender`
 * (the claimed identity is unregistered, so scoring it would punish an
 * identity nobody vouched for).
 *
 * This is a local judgement only. Scores are not gossiped, there is no
 * network-wide consensus, and a peer that abandons its identity for a
 * fresh keypair starts again at the initial score — reputation raises
 * the cost of abuse from one identity, it does not solve Sybil attacks.
 */

export type PenalizedDropReason = "bad-signature" | "replay" | "stale-timestamp" | "rate-limited";

export interface ReputationOptions {
  /** Score a peer starts with, and the value decay pulls back toward. Default 100. */
  readonly initialScore?: number;
  /** Score strictly below this triggers quarantine. Default 50. */
  readonly quarantineThreshold?: number;
  /** How long a quarantine lasts, in milliseconds. Default 60_000. */
  readonly quarantineMs?: number;
  /** Minimum score a peer returns with when quarantine expires. Default: the threshold. */
  readonly floorScore?: number;
  /** Points earned back per accepted envelope, capped at the initial score. Default 1. */
  readonly acceptedReward?: number;
  /** Points of decay toward the initial score per second. Default 0.1. */
  readonly decayPerSecond?: number;
  /** Per-reason penalty overrides; unspecified reasons keep their defaults. */
  readonly penalties?: Partial<Record<PenalizedDropReason, number>>;
}

export interface PeerReputationSnapshot {
  readonly peerId: string;
  /** Score after applying decay up to the snapshot instant. */
  readonly score: number;
  readonly quarantined: boolean;
  /** Epoch ms when the current quarantine ends, or null when not quarantined. */
  readonly quarantineUntil: number | null;
  readonly accepted: number;
  readonly penalizedDrops: number;
  readonly quarantineEvents: number;
  readonly dropsByReason: Partial<Record<PenalizedDropReason, number>>;
}

const DEFAULT_PENALTIES: Record<PenalizedDropReason, number> = {
  "bad-signature": 25,
  replay: 20,
  "stale-timestamp": 5,
  "rate-limited": 5,
};

interface PeerRecord {
  score: number;
  /** Instant the stored score was last materialized (decay applied up to here). */
  updatedAt: number;
  quarantineUntil: number | null;
  accepted: number;
  penalizedDrops: number;
  quarantineEvents: number;
  dropsByReason: Partial<Record<PenalizedDropReason, number>>;
}

function positiveFinite(name: string, value: number): number {
  if (!Number.isFinite(value) || value <= 0) throw new RangeError(`${name} must be a positive finite number`);
  return value;
}

function nonNegativeFinite(name: string, value: number): number {
  if (!Number.isFinite(value) || value < 0) throw new RangeError(`${name} must be a non-negative finite number`);
  return value;
}

export class PeerReputationTracker {
  readonly #initialScore: number;
  readonly #threshold: number;
  readonly #quarantineMs: number;
  readonly #floorScore: number;
  readonly #acceptedReward: number;
  readonly #decayPerSecond: number;
  readonly #penalties: Record<PenalizedDropReason, number>;
  readonly #peers = new Map<string, PeerRecord>();

  constructor(options: ReputationOptions = {}) {
    this.#initialScore = positiveFinite("initialScore", options.initialScore ?? 100);
    this.#threshold = nonNegativeFinite("quarantineThreshold", options.quarantineThreshold ?? 50);
    if (this.#threshold > this.#initialScore) throw new RangeError("quarantineThreshold must not exceed initialScore");
    this.#quarantineMs = positiveFinite("quarantineMs", options.quarantineMs ?? 60_000);
    this.#floorScore = nonNegativeFinite("floorScore", options.floorScore ?? this.#threshold);
    if (this.#floorScore > this.#initialScore) throw new RangeError("floorScore must not exceed initialScore");
    this.#acceptedReward = nonNegativeFinite("acceptedReward", options.acceptedReward ?? 1);
    this.#decayPerSecond = nonNegativeFinite("decayPerSecond", options.decayPerSecond ?? 0.1);
    this.#penalties = { ...DEFAULT_PENALTIES };
    for (const [reason, penalty] of Object.entries(options.penalties ?? {})) {
      this.#penalties[reason as PenalizedDropReason] = nonNegativeFinite(`penalties.${reason}`, penalty as number);
    }
  }

  /**
   * True when the peer is inside its cooldown at `now`. Checking an
   * expired quarantine releases it: the peer keeps whatever decay earned
   * during the cooldown, but never less than the floor score.
   */
  isQuarantined(peerId: string, now: number): boolean {
    const record = this.#peers.get(peerId);
    if (record === undefined || record.quarantineUntil === null) return false;
    if (now < record.quarantineUntil) return true;
    this.#materialize(record, now);
    record.score = Math.max(record.score, this.#floorScore);
    record.quarantineUntil = null;
    return false;
  }

  /**
   * Dock a peer for a penalized drop. Returns true when this drop pushed
   * the peer into quarantine. Drops recorded while already quarantined
   * change nothing: the cooldown is fixed, not extendable by knocking.
   */
  recordDrop(peerId: string, reason: PenalizedDropReason, now: number): boolean {
    if (this.isQuarantined(peerId, now)) return false;
    const record = this.#recordFor(peerId, now);
    this.#materialize(record, now);
    record.score = Math.max(0, record.score - this.#penalties[reason]);
    record.penalizedDrops += 1;
    record.dropsByReason[reason] = (record.dropsByReason[reason] ?? 0) + 1;
    if (record.score < this.#threshold) {
      record.quarantineUntil = now + this.#quarantineMs;
      record.quarantineEvents += 1;
      return true;
    }
    return false;
  }

  /** Reward a peer for an accepted envelope, capped at the initial score. */
  recordAccepted(peerId: string, now: number): void {
    const record = this.#recordFor(peerId, now);
    this.#materialize(record, now);
    record.score = Math.min(this.#initialScore, record.score + this.#acceptedReward);
    record.accepted += 1;
  }

  /** Snapshot of one peer, or undefined when the peer has no history here. */
  snapshot(peerId: string, now: number): PeerReputationSnapshot | undefined {
    const record = this.#peers.get(peerId);
    if (record === undefined) return undefined;
    return this.#snapshotOf(peerId, record, now);
  }

  /** Snapshots of every peer with history, sorted by peer id for determinism. */
  snapshots(now: number): PeerReputationSnapshot[] {
    return [...this.#peers.keys()].sort().map((peerId) => {
      const record = this.#peers.get(peerId) as PeerRecord;
      return this.#snapshotOf(peerId, record, now);
    });
  }

  #snapshotOf(peerId: string, record: PeerRecord, now: number): PeerReputationSnapshot {
    const quarantined = this.isQuarantined(peerId, now);
    this.#materialize(record, now);
    return {
      peerId,
      score: record.score,
      quarantined,
      quarantineUntil: record.quarantineUntil,
      accepted: record.accepted,
      penalizedDrops: record.penalizedDrops,
      quarantineEvents: record.quarantineEvents,
      dropsByReason: { ...record.dropsByReason },
    };
  }

  #recordFor(peerId: string, now: number): PeerRecord {
    let record = this.#peers.get(peerId);
    if (record === undefined) {
      record = {
        score: this.#initialScore,
        updatedAt: now,
        quarantineUntil: null,
        accepted: 0,
        penalizedDrops: 0,
        quarantineEvents: 0,
        dropsByReason: {},
      };
      this.#peers.set(peerId, record);
    }
    return record;
  }

  /** Apply linear decay toward the initial score up to `now`, in place. */
  #materialize(record: PeerRecord, now: number): void {
    const elapsedMs = now - record.updatedAt;
    if (elapsedMs <= 0) return;
    const step = (this.#decayPerSecond * elapsedMs) / 1000;
    if (record.score < this.#initialScore) record.score = Math.min(this.#initialScore, record.score + step);
    else if (record.score > this.#initialScore) record.score = Math.max(this.#initialScore, record.score - step);
    record.updatedAt = now;
  }
}
