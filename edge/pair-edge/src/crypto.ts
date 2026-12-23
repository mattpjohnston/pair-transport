/**
 * Web Crypto Ed25519 signing/verification for `rat_v1` relay tokens and ES256 VAPID JWTs.
 */

export const RAT_V1_PREFIX = "rat_v1";
export const RELAY_TOKEN_PROOF_PREFIX = "pair-edge/relay-token/v1";
export const PUSH_PROOF_PREFIX = "pair-edge/push/v1";

export type TokenTier = "bootstrap" | "paired";

export interface RelayAccessTokenClaims {
  readonly v: 1;
  readonly kid: string;
  readonly eid: string;
  readonly rgn: string;
  readonly exp: number;
  readonly tier: TokenTier;
  readonly kbps: number;
}

export interface EdgeEd25519Keypair {
  readonly kid: string;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  readonly publicKeyHex: string;
}

export interface VapidKeypair {
  readonly subject: string;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  readonly publicKeyBase64Url: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCryptoKeyPair(value: CryptoKey | CryptoKeyPair): value is CryptoKeyPair {
  return "publicKey" in value && "privateKey" in value;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array | null {
  const normalized = hex.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length % 2 !== 0 || !/^[0-9a-f]+$/.test(normalized)) {
    return null;
  }
  const out = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
    out[i] = byte;
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const std = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(std);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function base64AnyDecode(input: string): Uint8Array | null {
  const cleaned = input.trim().replace(/\s+/g, "");
  if (cleaned.length === 0 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(cleaned)) {
    return null;
  }
  const normalized = cleaned.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/g, "");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export async function generateEd25519Keypair(kid: string): Promise<EdgeEd25519Keypair> {
  const generated = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  if (!isCryptoKeyPair(generated)) {
    throw new Error("expected Ed25519 CryptoKeyPair");
  }
  const exported = await crypto.subtle.exportKey("raw", generated.publicKey);
  if (!(exported instanceof ArrayBuffer)) {
    throw new Error("expected raw ArrayBuffer public key");
  }
  const rawPub = new Uint8Array(exported);
  return {
    kid,
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
    publicKeyHex: bytesToHex(rawPub),
  };
}

export async function importEd25519Keypair(
  kid: string,
  pkcs8Base64: string,
  publicKeyHex: string,
): Promise<EdgeEd25519Keypair> {
  const privBytes = base64AnyDecode(pkcs8Base64);
  const pubBytes = hexToBytes(publicKeyHex);
  if (!privBytes || !pubBytes || pubBytes.length !== 32) {
    throw new Error("invalid Ed25519 signing key encoding");
  }
  const privateKey = await crypto.subtle.importKey("pkcs8", privBytes, { name: "Ed25519" }, false, ["sign"]);
  const publicKey = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
  return {
    kid,
    privateKey,
    publicKey,
    publicKeyHex: publicKeyHex.trim().toLowerCase(),
  };
}

export function buildTokenProofMessage(eidHex: string, ts: number, nonce: string, rgn: string): Uint8Array {
  return textEncoder.encode(`${RELAY_TOKEN_PROOF_PREFIX}\n${eidHex}\n${ts}\n${nonce}\n${rgn}`);
}

export function buildPushProofMessage(
  eidHex: string,
  ts: number,
  nonce: string,
  event: string,
  runHint: string,
): Uint8Array {
  return textEncoder.encode(`${PUSH_PROOF_PREFIX}\n${eidHex}\n${ts}\n${nonce}\n${event}\n${runHint}`);
}

async function verifyRawEd25519Proof(eidHex: string, msg: Uint8Array, sigBase64Url: string): Promise<boolean> {
  const pubBytes = hexToBytes(eidHex);
  if (!pubBytes || pubBytes.length !== 32) {
    return false;
  }
  const sigBytes = base64UrlDecode(sigBase64Url);
  if (!sigBytes || sigBytes.length !== 64) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, sigBytes, msg);
  } catch {
    return false;
  }
}

export async function verifyClientEndpointProof(
  eidHex: string,
  ts: number,
  nonce: string,
  rgn: string,
  sigBase64Url: string,
): Promise<boolean> {
  return verifyRawEd25519Proof(eidHex, buildTokenProofMessage(eidHex.toLowerCase(), ts, nonce, rgn), sigBase64Url);
}

export async function verifyPushEndpointProof(
  eidHex: string,
  ts: number,
  nonce: string,
  event: string,
  runHint: string,
  sigBase64Url: string,
): Promise<boolean> {
  return verifyRawEd25519Proof(
    eidHex,
    buildPushProofMessage(eidHex.toLowerCase(), ts, nonce, event, runHint),
    sigBase64Url,
  );
}

/**
 * Mints a `rat_v1.<base64url(json)>.<base64url(ed25519_sig)>` token matching Rust `pair-core::token`.
 */
export async function mintRatV1Token(
  signer: EdgeEd25519Keypair,
  claims: Omit<RelayAccessTokenClaims, "v" | "kid">,
): Promise<string> {
  const fullClaims: RelayAccessTokenClaims = {
    v: 1,
    kid: signer.kid,
    eid: claims.eid.toLowerCase(),
    rgn: claims.rgn,
    exp: claims.exp,
    tier: claims.tier,
    kbps: claims.kbps,
  };
  const payloadBytes = textEncoder.encode(JSON.stringify(fullClaims));
  const payloadB64 = base64UrlEncode(payloadBytes);
  const signingInput = `${RAT_V1_PREFIX}.${payloadB64}`;
  const sigBuf = await crypto.subtle.sign("Ed25519", signer.privateKey, textEncoder.encode(signingInput));
  const sigB64 = base64UrlEncode(new Uint8Array(sigBuf));
  return `${signingInput}.${sigB64}`;
}

export async function verifyRatV1Token(publicKey: CryptoKey, token: string): Promise<RelayAccessTokenClaims | null> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== RAT_V1_PREFIX) {
    return null;
  }
  const payloadB64 = parts[1];
  const sigB64 = parts[2];
  if (!payloadB64 || !sigB64) {
    return null;
  }
  const sigBytes = base64UrlDecode(sigB64);
  const payloadBytes = base64UrlDecode(payloadB64);
  if (!sigBytes || sigBytes.length !== 64 || !payloadBytes) {
    return null;
  }
  const signingInput = `${RAT_V1_PREFIX}.${payloadB64}`;
  const valid = await crypto.subtle.verify("Ed25519", publicKey, sigBytes, textEncoder.encode(signingInput));
  if (!valid) {
    return null;
  }
  const parsed: unknown = JSON.parse(textDecoder.decode(payloadBytes));
  if (!isRecord(parsed)) {
    return null;
  }
  const v = parsed["v"];
  const kid = parsed["kid"];
  const eid = parsed["eid"];
  const rgn = parsed["rgn"];
  const exp = parsed["exp"];
  const tier = parsed["tier"];
  const kbps = parsed["kbps"];
  if (
    v !== 1 ||
    typeof kid !== "string" ||
    typeof eid !== "string" ||
    typeof rgn !== "string" ||
    typeof exp !== "number" ||
    (tier !== "bootstrap" && tier !== "paired") ||
    typeof kbps !== "number"
  ) {
    return null;
  }
  return { v, kid, eid, rgn, exp, tier, kbps };
}

export async function generateVapidKeypair(subject: string): Promise<VapidKeypair> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  if (!isCryptoKeyPair(pair)) {
    throw new Error("expected P-256 CryptoKeyPair");
  }
  const exported = await crypto.subtle.exportKey("raw", pair.publicKey);
  if (!(exported instanceof ArrayBuffer)) {
    throw new Error("expected raw ArrayBuffer VAPID public key");
  }
  const rawPub = new Uint8Array(exported);
  return {
    subject,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyBase64Url: base64UrlEncode(rawPub),
  };
}

export async function importVapidKeypair(
  subject: string,
  pkcs8Base64: string,
  publicKeyBase64Url: string,
): Promise<VapidKeypair> {
  const privBytes = base64AnyDecode(pkcs8Base64);
  const pubBytes = base64AnyDecode(publicKeyBase64Url);
  if (!privBytes || !pubBytes) {
    throw new Error("invalid VAPID key encoding");
  }
  const privateKey = await crypto.subtle.importKey("pkcs8", privBytes, { name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
  ]);
  const publicKey = await crypto.subtle.importKey("raw", pubBytes, { name: "ECDSA", namedCurve: "P-256" }, false, [
    "verify",
  ]);
  return {
    subject,
    privateKey,
    publicKey,
    publicKeyBase64Url,
  };
}

/**
 * Signs an RFC 8292 VAPID ES256 JWT scoped to the push endpoint origin.
 */
export async function signVapidJwt(vapid: VapidKeypair, audienceOrigin: string, expUnix: number): Promise<string> {
  const headerB64 = base64UrlEncode(textEncoder.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payloadB64 = base64UrlEncode(
    textEncoder.encode(JSON.stringify({ aud: audienceOrigin, exp: expUnix, sub: vapid.subject })),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    vapid.privateKey,
    textEncoder.encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
}
