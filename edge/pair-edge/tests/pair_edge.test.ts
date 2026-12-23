import { describe, expect, it } from "vitest";
import {
  base64UrlEncode,
  buildPushProofMessage,
  buildTokenProofMessage,
  generateEd25519Keypair,
  generateVapidKeypair,
  verifyRatV1Token,
} from "../src/crypto.ts";
import worker, { createPairEdgeApp, handleWorkerFetch, type RelayDirectoryEntry } from "../src/index.ts";
import type { PushDispatchRequest } from "../src/push.ts";
import { SlidingWindowRateLimiter, normalizeSubnetKey } from "../src/ratelimit.ts";

const TEST_RELAYS: readonly RelayDirectoryEntry[] = [
  {
    id: "eu1",
    region: "eu1",
    url: "https://eu1.relay.example.com/",
    quic_port: 7842,
    min_protocol_version: "iroh-relay-v3",
  },
  {
    id: "us1",
    region: "us1",
    url: "https://us1.relay.example.com/",
    quic_port: 7842,
    min_protocol_version: "iroh-relay-v3",
  },
];

async function makeSignedRequest(
  client: Awaited<ReturnType<typeof generateEd25519Keypair>>,
  ts: number,
  nonce: string,
  rgn: string,
  clientKind: "native" | "browser" = "native",
) {
  const msg = buildTokenProofMessage(client.publicKeyHex, ts, nonce, rgn);
  const sigBuf = await crypto.subtle.sign("Ed25519", client.privateKey, msg);
  return {
    eid: client.publicKeyHex,
    ts,
    nonce,
    rgn,
    client_kind: clientKind,
    sig: base64UrlEncode(new Uint8Array(sigBuf)),
  };
}

async function makeSignedPushAuth(
  client: Awaited<ReturnType<typeof generateEd25519Keypair>>,
  ts: number,
  nonce: string,
  event: string,
  runHint: string,
) {
  const msg = buildPushProofMessage(client.publicKeyHex, ts, nonce, event, runHint);
  const sigBuf = await crypto.subtle.sign("Ed25519", client.privateKey, msg);
  return {
    eid: client.publicKeyHex,
    ts,
    nonce,
    sig: base64UrlEncode(new Uint8Array(sigBuf)),
  };
}

function arrayBufferToStdBase64(value: ArrayBuffer | JsonWebKey): string {
  if (!(value instanceof ArrayBuffer)) {
    throw new Error("expected ArrayBuffer export");
  }
  const bytes = new Uint8Array(value);
  let bin = "";
  for (const b of bytes) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin);
}

describe("pair-edge Cloudflare Worker", () => {
  it("serves /v1/relays.json with iroh-relay-v3 metadata and signing keys", async () => {
    const signer = await generateEd25519Keypair("k2026-12");
    const vapid = await generateVapidKeypair("mailto:ops@example.com");
    const app = createPairEdgeApp({
      tokenSigner: signer,
      vapidSigner: vapid,
      relays: TEST_RELAYS,
    });

    const res = await app.fetch(new Request("https://edge.example.com/v1/relays.json"));
    expect(res.status).toBe(200);
    const body = await res.json<{
      min_protocol_version: string;
      relays: RelayDirectoryEntry[];
      signing_keys: Array<{ kid: string; pubkey_hex: string }>;
    }>();
    expect(body.min_protocol_version).toBe("iroh-relay-v3");
    expect(body.relays).toHaveLength(2);
    expect(body.signing_keys[0]?.kid).toBe("k2026-12");
    expect(body.signing_keys[0]?.pubkey_hex).toBe(signer.publicKeyHex);
  });

  it("verifies Ed25519 PoP, mints signed rat_v1 tokens, rejects forged signatures, and rate limits", async () => {
    const now = 1_800_000_000;
    const signer = await generateEd25519Keypair("k2026-12");
    const vapid = await generateVapidKeypair("mailto:ops@example.com");
    const client = await generateEd25519Keypair("client-1");
    const imposter = await generateEd25519Keypair("imposter");

    const app = createPairEdgeApp({
      tokenSigner: signer,
      vapidSigner: vapid,
      relays: TEST_RELAYS,
      maxTokenMintsPerWindow: 2,
      rateLimitWindowSecs: 3600,
      nowSecs: () => now,
    });

    const validPayload = await makeSignedRequest(client, now, "nonce-native-0001", "eu1", "native");
    const okRes = await app.fetch(
      new Request("https://edge.example.com/v1/relay-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.10",
        },
        body: JSON.stringify(validPayload),
      }),
    );
    expect(okRes.status).toBe(200);
    const okBody = await okRes.json<{ token: string; ttl_secs: number; exp: number }>();
    expect(okBody.ttl_secs).toBe(900);
    expect(okBody.token.startsWith("rat_v1.")).toBe(true);

    const claims = await verifyRatV1Token(signer.publicKey, okBody.token);
    expect(claims).not.toBeNull();
    expect(claims?.eid).toBe(client.publicKeyHex);
    expect(claims?.rgn).toBe("eu1");
    expect(claims?.exp).toBe(now + 900);
    expect(claims?.kbps).toBe(512);

    const browserPayload = await makeSignedRequest(client, now, "nonce-browser-0002", "eu1", "browser");
    const browserRes = await app.fetch(
      new Request("https://edge.example.com/v1/relay-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.99",
        },
        body: JSON.stringify(browserPayload),
      }),
    );
    expect(browserRes.status).toBe(200);
    const browserBody = await browserRes.json<{ ttl_secs: number }>();
    expect(browserBody.ttl_secs).toBe(120);

    const limitedRes = await app.fetch(
      new Request("https://edge.example.com/v1/relay-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify(browserPayload),
      }),
    );
    expect(limitedRes.status).toBe(429);
    expect(limitedRes.headers.get("Retry-After")).toBeTruthy();

    const forgedPayload = await makeSignedRequest(imposter, now, "nonce-forged-0003", "eu1");
    forgedPayload.eid = client.publicKeyHex;
    const forgedRes = await app.fetch(
      new Request("https://edge.example.com/v1/relay-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.5",
        },
        body: JSON.stringify(forgedPayload),
      }),
    );
    expect(forgedRes.status).toBe(401);

    const stalePayload = await makeSignedRequest(client, now - 120, "nonce-stale-0004", "eu1");
    const staleRes = await app.fetch(
      new Request("https://edge.example.com/v1/relay-token", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.6",
        },
        body: JSON.stringify(stalePayload),
      }),
    );
    expect(staleRes.status).toBe(401);
  });

  it("enforces zero-knowledge, Ed25519 auth, provider allowlist, and rate limits on /v1/push", async () => {
    const now = 1_800_000_000;
    const signer = await generateEd25519Keypair("k2026-12");
    const vapid = await generateVapidKeypair("mailto:ops@example.com");
    const host = await generateEd25519Keypair("host-1");
    const captured: PushDispatchRequest[] = [];

    const app = createPairEdgeApp({
      tokenSigner: signer,
      vapidSigner: vapid,
      relays: TEST_RELAYS,
      nowSecs: () => now,
      pushDispatcher: async (req) => {
        captured.push(req);
        return { ok: true, status: 201 };
      },
    });

    const validAuth = await makeSignedPushAuth(host, now, "push-nonce-0001", "gate_pending", "run_01abc");

    // 1. Reject payload containing plaintext prompt!
    const promptRes = await app.fetch(
      new Request("https://edge.example.com/v1/push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          auth: validAuth,
          subscription: { endpoint: "https://web.push.apple.com/Q12345" },
          host_label: "ws-fedora",
          event: "gate_pending",
          run_hint: "run_01abc",
          prompt: "Delete production DB?",
        }),
      }),
    );
    expect(promptRes.status).toBe(400);
    expect(captured).toHaveLength(0);

    // 2. Reject payload containing plaintext diff!
    const diffRes = await app.fetch(
      new Request("https://edge.example.com/v1/push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          auth: validAuth,
          subscription: { endpoint: "https://web.push.apple.com/Q12345" },
          host_label: "ws-fedora",
          event: "gate_pending",
          run_hint: "run_01abc",
          diff: "--- a/secret.rs\n+++ b/secret.rs",
        }),
      }),
    );
    expect(diffRes.status).toBe(400);
    expect(captured).toHaveLength(0);

    // 3. Reject SSRF to non-allowlisted host!
    const ssrfRes = await app.fetch(
      new Request("https://edge.example.com/v1/push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          auth: validAuth,
          subscription: { endpoint: "https://internal.corp.example/steal-vapid" },
          host_label: "ws-fedora",
          event: "gate_pending",
          run_hint: "run_01abc",
        }),
      }),
    );
    expect(ssrfRes.status).toBe(400);
    expect(captured).toHaveLength(0);

    // 4. Reject forged Ed25519 signature on /v1/push!
    const forgedAuth = { ...validAuth, sig: base64UrlEncode(new Uint8Array(64)) };
    const unauthRes = await app.fetch(
      new Request("https://edge.example.com/v1/push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          auth: forgedAuth,
          subscription: { endpoint: "https://web.push.apple.com/Q12345" },
          host_label: "ws-fedora",
          event: "gate_pending",
          run_hint: "run_01abc",
        }),
      }),
    );
    expect(unauthRes.status).toBe(401);
    expect(captured).toHaveLength(0);

    // 5. Accept authenticated opaque wake trigger to allowlisted push provider!
    const validRes = await app.fetch(
      new Request("https://edge.example.com/v1/push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          auth: validAuth,
          subscription: { endpoint: "https://web.push.apple.com/Q12345" },
          host_label: "ws-fedora",
          event: "gate_pending",
          run_hint: "run_01abc",
        }),
      }),
    );
    expect(validRes.status).toBe(202);
    expect(captured).toHaveLength(1);
    expect(captured[0]?.vapidAuthorization.startsWith("vapid t=")).toBe(true);
    expect(captured[0]?.vapidAuthorization).toContain(`, k=${vapid.publicKeyBase64Url}`);
    expect(captured[0]?.bodyJson).toBe(
      JSON.stringify({
        host_label: "ws-fedora",
        event: "gate_pending",
        run_hint: "run_01abc",
      }),
    );
  });

  it("normalizes IPv6 /48 & IPv4-mapped IPv6 subnets canonically and bounds rate-limiter memory", () => {
    expect(normalizeSubnetKey("2001:db8::1")).toBe("v6:2001:0db8:0000::/48");
    expect(normalizeSubnetKey("2001:0db8:0000:abcd::9")).toBe("v6:2001:0db8:0000::/48");
    expect(normalizeSubnetKey("::ffff:198.51.100.42")).toBe("v4:198.51.100.0/24");
    expect(normalizeSubnetKey("::ffff:c633:642a")).toBe("v4:198.51.100.0/24");

    const limiter = new SlidingWindowRateLimiter(1, 60, 3);
    expect(limiter.check("198.51.100.1", 100).allowed).toBe(true);
    expect(limiter.check("198.51.101.1", 100).allowed).toBe(true);
    expect(limiter.check("198.51.102.1", 100).allowed).toBe(true);
    expect(limiter.check("198.51.103.1", 100).allowed).toBe(true);
    expect(limiter.size()).toBeLessThanOrEqual(3);
  });

  it("exports a Cloudflare Worker default fetch handler that loads standard Base64 PKCS#8 env secrets and fails closed on bad config", async () => {
    expect(typeof worker.fetch).toBe("function");
    const unconfigured = await handleWorkerFetch(new Request("https://edge.example.com/v1/relays.json"), {});
    expect(unconfigured.status).toBe(503);

    // Export freshly generated Ed25519 & P-256 keys as standard Base64 PKCS#8 (with + / =).
    const edSigner = await generateEd25519Keypair("k-std-b64");
    const vapidSigner = await generateVapidKeypair("mailto:ops@example.com");
    const edPkcs8 = await crypto.subtle.exportKey("pkcs8", edSigner.privateKey);
    const vapidPkcs8 = await crypto.subtle.exportKey("pkcs8", vapidSigner.privateKey);

    const validEnv = {
      RAT_SIGNING_KID: "k-std-b64",
      RAT_SIGNING_PRIVATE_KEY_PKCS8_B64: arrayBufferToStdBase64(edPkcs8),
      RAT_SIGNING_PUBLIC_KEY_HEX: edSigner.publicKeyHex,
      VAPID_SUBJECT: "mailto:ops@example.com",
      VAPID_PRIVATE_KEY_PKCS8_B64: arrayBufferToStdBase64(vapidPkcs8),
      VAPID_PUBLIC_KEY_B64URL: vapidSigner.publicKeyBase64Url,
      RELAYS_JSON: JSON.stringify(TEST_RELAYS),
    };
    const okRes = await handleWorkerFetch(new Request("https://edge.example.com/v1/relays.json"), validEnv);
    expect(okRes.status).toBe(200);

    // Malformed RELAYS_JSON must fail closed with 503 instead of throwing uncaught 1101.
    const badRes = await handleWorkerFetch(new Request("https://edge.example.com/v1/relays.json"), {
      ...validEnv,
      RELAYS_JSON: "{not-json",
    });
    expect(badRes.status).toBe(503);
  });
});
