import { createHash, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";

/**
 * A node identity is an Ed25519 keypair. The node id is the SHA-256 hex
 * digest of the public key's SPKI DER encoding, so an id is a commitment
 * to exactly one public key: a peer cannot claim another node's id with a
 * different key, because the id is recomputed from the key on registration.
 */
export interface NodeIdentity {
  /** SHA-256 hex of the SPKI DER public key. */
  readonly nodeId: string;
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
  /** Base64 SPKI DER public key, the wire form peers exchange. */
  readonly publicKeyDer: string;
}

/** The public half of an identity, as exchanged during discovery. */
export interface PeerInfo {
  readonly nodeId: string;
  /** Base64 SPKI DER public key. */
  readonly publicKeyDer: string;
}

export function nodeIdForPublicKeyDer(publicKeyDer: string): string {
  return createHash("sha256").update(Buffer.from(publicKeyDer, "base64")).digest("hex");
}

export function createIdentity(): NodeIdentity {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyDer = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  return { nodeId: nodeIdForPublicKeyDer(publicKeyDer), publicKey, privateKey, publicKeyDer };
}

export function peerInfoOf(identity: NodeIdentity): PeerInfo {
  return { nodeId: identity.nodeId, publicKeyDer: identity.publicKeyDer };
}

/**
 * Validate a PeerInfo received from the wire: the claimed nodeId must be
 * the digest of the claimed key, and the key must parse as Ed25519.
 * Returns the parsed public key, or null when the info is not trustworthy
 * enough to register.
 */
export function parsePeerInfo(info: PeerInfo): KeyObject | null {
  if (typeof info.nodeId !== "string" || typeof info.publicKeyDer !== "string") return null;
  if (nodeIdForPublicKeyDer(info.publicKeyDer) !== info.nodeId) return null;
  try {
    const key = createPublicKey({ key: Buffer.from(info.publicKeyDer, "base64"), format: "der", type: "spki" });
    return key.asymmetricKeyType === "ed25519" ? key : null;
  } catch {
    return null;
  }
}

export function signBytes(identity: NodeIdentity, data: Buffer): string {
  return sign(null, data, identity.privateKey).toString("base64url");
}

export function verifyBytes(publicKey: KeyObject, data: Buffer, signatureB64Url: string): boolean {
  try {
    const signature = Buffer.from(signatureB64Url, "base64url");
    if (signature.length !== 64) return false; // Ed25519 signatures are 64 bytes
    return verify(null, data, publicKey, signature);
  } catch {
    return false;
  }
}
