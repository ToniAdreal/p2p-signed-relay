import { randomBytes } from "node:crypto";
import { signBytes, verifyBytes, type NodeIdentity } from "./identity.js";
import type { KeyObject } from "node:crypto";

/**
 * A signed message envelope. `to` is a node id, or null for broadcast.
 * The signature covers the canonical serialization of every other field,
 * so any tampering with sender, recipient, timestamp, nonce, or payload
 * invalidates it.
 */
export interface SignedEnvelope {
  readonly v: 1;
  readonly from: string;
  readonly to: string | null;
  /** Milliseconds since epoch, as claimed by the sender. */
  readonly ts: number;
  /** Unique per (sender, message); the replay window keys on it. */
  readonly nonce: string;
  readonly payload: unknown;
  /** Base64url Ed25519 signature over canonicalEnvelopeBytes. */
  readonly sig: string;
}

export interface CreateEnvelopeOptions {
  readonly to: string | null;
  readonly payload: unknown;
  readonly ts?: number;
  readonly nonce?: string;
}

/**
 * Deterministic JSON: object keys sorted recursively, arrays kept in
 * order, non-finite numbers and undefined rejected rather than silently
 * serialized as null/absent. Two payloads that differ only in key order
 * canonicalize to identical bytes, so signatures are key-order invariant.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("payload numbers must be finite");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  throw new TypeError(`payload value of type ${typeof value} is not JSON-serializable`);
}

/** The exact bytes the signature covers. Line-oriented so fields cannot blur together. */
export function canonicalEnvelopeBytes(env: Omit<SignedEnvelope, "sig">): Buffer {
  const lines = [
    "p2p-signed-relay/v1",
    `from:${env.from}`,
    `to:${env.to ?? "*"}`,
    `ts:${env.ts}`,
    `nonce:${env.nonce}`,
    `payload:${canonicalJson(env.payload)}`,
  ];
  return Buffer.from(lines.join("\n"), "utf8");
}

export function createEnvelope(identity: NodeIdentity, options: CreateEnvelopeOptions): SignedEnvelope {
  const unsigned: Omit<SignedEnvelope, "sig"> = {
    v: 1,
    from: identity.nodeId,
    to: options.to,
    ts: options.ts ?? Date.now(),
    nonce: options.nonce ?? randomBytes(16).toString("hex"),
    payload: options.payload,
  };
  return { ...unsigned, sig: signBytes(identity, canonicalEnvelopeBytes(unsigned)) };
}

export type EnvelopeShapeResult =
  | { readonly ok: true; readonly envelope: SignedEnvelope }
  | { readonly ok: false; readonly reason: string };

/** Structural validation of an untrusted envelope candidate. Never throws. */
export function parseEnvelope(candidate: unknown): EnvelopeShapeResult {
  if (typeof candidate !== "object" || candidate === null) return { ok: false, reason: "not an object" };
  const e = candidate as Record<string, unknown>;
  if (e.v !== 1) return { ok: false, reason: "unsupported version" };
  if (typeof e.from !== "string" || e.from.length === 0) return { ok: false, reason: "missing from" };
  if (e.to !== null && typeof e.to !== "string") return { ok: false, reason: "to must be a node id or null" };
  if (typeof e.ts !== "number" || !Number.isFinite(e.ts)) return { ok: false, reason: "ts must be a finite number" };
  if (typeof e.nonce !== "string" || e.nonce.length === 0) return { ok: false, reason: "missing nonce" };
  if (!("payload" in e)) return { ok: false, reason: "missing payload" };
  if (typeof e.sig !== "string" || e.sig.length === 0) return { ok: false, reason: "missing sig" };
  try {
    canonicalJson(e.payload);
  } catch {
    return { ok: false, reason: "payload is not canonicalizable JSON" };
  }
  return {
    ok: true,
    envelope: { v: 1, from: e.from, to: e.to as string | null, ts: e.ts, nonce: e.nonce, payload: e.payload, sig: e.sig },
  };
}

export function verifyEnvelopeSignature(envelope: SignedEnvelope, senderPublicKey: KeyObject): boolean {
  return verifyBytes(senderPublicKey, canonicalEnvelopeBytes(envelope), envelope.sig);
}
