/**
 * Cloudflare Worker (`pair-edge`) control plane for `pair-transport`.
 *
 * Serves:
 * - `POST /v1/relay-token`: Verifies client Ed25519 proof-of-possession, enforces subnet rate limits,
 *   and mints short-lived `rat_v1` relay tokens bound to the caller's `EndpointId`.
 * - `GET /v1/relays.json`: Regional relay directory and active `rat_v1` public signing keys.
 * - `POST /v1/push`: Authenticated, rate-limited zero-knowledge VAPID wake trigger (hard-rejects
 *   plaintext prompt/diff payloads and non-allowlisted push endpoints).
 */

import { Hono } from "hono";
import {
  type EdgeEd25519Keypair,
  type VapidKeypair,
  importEd25519Keypair,
  importVapidKeypair,
  isRecord,
  mintRatV1Token,
  verifyClientEndpointProof,
  verifyPushEndpointProof,
} from "./crypto.ts";
import { type PushDispatcher, dispatchVapidWake, validateZeroKnowledgePushPayload } from "./push.ts";
import { SlidingWindowRateLimiter } from "./ratelimit.ts";

export interface RelayDirectoryEntry {
  readonly id: string;
  readonly region: string;
  readonly url: string;
  readonly quic_port: number;
  readonly min_protocol_version: "iroh-relay-v3";
}

export interface PairEdgeOptions {
  readonly tokenSigner: EdgeEd25519Keypair;
  readonly vapidSigner: VapidKeypair;
  readonly relays: readonly RelayDirectoryEntry[];
  readonly maxTokenMintsPerWindow?: number;
  readonly rateLimitWindowSecs?: number;
  readonly nowSecs?: () => number;
  readonly pushDispatcher?: PushDispatcher;
}

export interface PairEdgeEnv {
  readonly RAT_SIGNING_KID?: string;
  readonly RAT_SIGNING_PRIVATE_KEY_PKCS8_B64?: string;
  readonly RAT_SIGNING_PUBLIC_KEY_HEX?: string;
  readonly VAPID_SUBJECT?: string;
  readonly VAPID_PRIVATE_KEY_PKCS8_B64?: string;
  readonly VAPID_PUBLIC_KEY_B64URL?: string;
  readonly RELAYS_JSON?: string;
}

const MAX_CLOCK_SKEW_SECS = 60;
const NATIVE_TOKEN_TTL_SECS = 15 * 60;
const BROWSER_TOKEN_TTL_SECS = 2 * 60;
const DEFAULT_FREE_KBPS = 512;

export function createPairEdgeApp(options: PairEdgeOptions): Hono {
  const app = new Hono();
  const rateLimiter = new SlidingWindowRateLimiter(
    options.maxTokenMintsPerWindow ?? 20,
    options.rateLimitWindowSecs ?? 3600,
  );
  const pushRateLimiter = new SlidingWindowRateLimiter(
    options.maxTokenMintsPerWindow ?? 30,
    options.rateLimitWindowSecs ?? 3600,
  );
  const nowSecs = options.nowSecs ?? (() => Math.floor(Date.now() / 1000));
  const allowedRegions = new Set<string>(["*", ...options.relays.map((r) => r.region)]);

  app.onError((err, c) => {
    console.error("pair-edge internal error", { message: err.message });
    return c.json({ error: "internal_error" }, 500);
  });

  app.get("/v1/relays.json", (c) => {
    c.header("Cache-Control", "public, max-age=60");
    return c.json({
      version: 1,
      min_protocol_version: "iroh-relay-v3",
      relays: options.relays,
      signing_keys: [
        {
          kid: options.tokenSigner.kid,
          alg: "Ed25519",
          pubkey_hex: options.tokenSigner.publicKeyHex,
        },
      ],
    });
  });

  app.post("/v1/relay-token", async (c) => {
    const now = nowSecs();
    const clientIp =
      c.req.header("CF-Connecting-IP") ?? c.req.header("X-Forwarded-For")?.split(",")[0]?.trim() ?? "127.0.0.1";

    const rl = rateLimiter.check(clientIp, now);
    if (!rl.allowed) {
      c.header("Retry-After", String(rl.retryAfterSecs));
      return c.json({ error: "rate_limited", retry_after_secs: rl.retryAfterSecs }, 429);
    }

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: "invalid_json" }, 400);
    }

    const parsed = parseTokenRequest(rawBody);
    if (!parsed.ok) {
      return c.json({ error: "invalid_request", details: parsed.error }, 400);
    }

    const { eid, ts, nonce, sig, rgn, clientKind } = parsed.value;
    if (Math.abs(now - ts) > MAX_CLOCK_SKEW_SECS) {
      return c.json({ error: "timestamp_out_of_range" }, 401);
    }
    if (!allowedRegions.has(rgn)) {
      return c.json({ error: "unknown_region" }, 400);
    }

    const sigValid = await verifyClientEndpointProof(eid, ts, nonce, rgn, sig);
    if (!sigValid) {
      return c.json({ error: "invalid_signature" }, 401);
    }

    const ttlSecs = clientKind === "browser" ? BROWSER_TOKEN_TTL_SECS : NATIVE_TOKEN_TTL_SECS;
    const exp = now + ttlSecs;
    const token = await mintRatV1Token(options.tokenSigner, {
      eid,
      rgn,
      exp,
      tier: "bootstrap",
      kbps: DEFAULT_FREE_KBPS,
    });

    c.header("Cache-Control", "no-store");
    return c.json({
      token,
      kid: options.tokenSigner.kid,
      eid,
      rgn,
      exp,
      ttl_secs: ttlSecs,
      tier: "bootstrap",
      kbps: DEFAULT_FREE_KBPS,
    });
  });

  app.post("/v1/push", async (c) => {
    const now = nowSecs();
    const clientIp =
      c.req.header("CF-Connecting-IP") ?? c.req.header("X-Forwarded-For")?.split(",")[0]?.trim() ?? "127.0.0.1";

    const rl = pushRateLimiter.check(clientIp, now);
    if (!rl.allowed) {
      c.header("Retry-After", String(rl.retryAfterSecs));
      return c.json({ error: "rate_limited", retry_after_secs: rl.retryAfterSecs }, 429);
    }

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: "invalid_json" }, 400);
    }

    const validated = validateZeroKnowledgePushPayload(rawBody);
    if (!validated.ok) {
      return c.json({ error: "rejected_payload", details: validated.error }, 400);
    }

    const { auth, event, run_hint } = validated.trigger;
    if (Math.abs(now - auth.ts) > MAX_CLOCK_SKEW_SECS) {
      return c.json({ error: "timestamp_out_of_range" }, 401);
    }
    const authValid = await verifyPushEndpointProof(auth.eid, auth.ts, auth.nonce, event, run_hint, auth.sig);
    if (!authValid) {
      return c.json({ error: "invalid_signature" }, 401);
    }

    const dispatched = await dispatchVapidWake(options.vapidSigner, validated.trigger, now, options.pushDispatcher);

    if (!dispatched.ok) {
      return c.json({ error: "push_upstream_failed", upstream_status: dispatched.status }, 502);
    }

    return c.json(
      {
        queued: true,
        event: validated.trigger.event,
        run_hint: validated.trigger.run_hint,
      },
      202,
    );
  });

  return app;
}

interface ParsedTokenRequest {
  readonly eid: string;
  readonly ts: number;
  readonly nonce: string;
  readonly sig: string;
  readonly rgn: string;
  readonly clientKind: "native" | "browser";
}

function parseTokenRequest(
  raw: unknown,
): { readonly ok: true; readonly value: ParsedTokenRequest } | { readonly ok: false; readonly error: string } {
  if (!isRecord(raw)) {
    return { ok: false, error: "body must be a JSON object" };
  }
  const eid = raw["eid"];
  if (typeof eid !== "string" || !/^[0-9a-fA-F]{64}$/.test(eid)) {
    return { ok: false, error: "eid must be 64 hex characters" };
  }
  const ts = raw["ts"];
  if (typeof ts !== "number" || !Number.isInteger(ts) || ts <= 0) {
    return { ok: false, error: "ts must be a positive Unix timestamp integer" };
  }
  const nonce = raw["nonce"];
  if (typeof nonce !== "string" || nonce.length < 8 || nonce.length > 64 || !/^[\x21-\x7e]+$/.test(nonce)) {
    return { ok: false, error: "nonce must be 8..64 printable ASCII characters" };
  }
  const sig = raw["sig"];
  if (typeof sig !== "string" || sig.length === 0 || sig.length > 128) {
    return { ok: false, error: "sig must be a base64url Ed25519 signature" };
  }
  const rgnRaw = raw["rgn"];
  const rgn = rgnRaw === undefined ? "*" : rgnRaw;
  if (typeof rgn !== "string" || rgn.length === 0 || rgn.length > 16) {
    return { ok: false, error: "rgn must be a region string or *" };
  }
  const kindRaw = raw["client_kind"];
  let clientKind: "native" | "browser" = "native";
  if (kindRaw !== undefined) {
    if (kindRaw !== "native" && kindRaw !== "browser") {
      return { ok: false, error: "client_kind must be native or browser" };
    }
    clientKind = kindRaw;
  }

  return {
    ok: true,
    value: {
      eid: eid.toLowerCase(),
      ts,
      nonce,
      sig,
      rgn,
      clientKind,
    },
  };
}

function parseRelaysEnv(raw: string | undefined): RelayDirectoryEntry[] {
  if (!raw) {
    return [];
  }
  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    return [];
  }
  const entries: RelayDirectoryEntry[] = [];
  for (const item of parsed) {
    if (!isRecord(item)) {
      continue;
    }
    const id = item["id"];
    const region = item["region"];
    const url = item["url"];
    const quicPort = item["quic_port"];
    if (
      typeof id === "string" &&
      typeof region === "string" &&
      typeof url === "string" &&
      typeof quicPort === "number"
    ) {
      entries.push({
        id,
        region,
        url,
        quic_port: quicPort,
        min_protocol_version: "iroh-relay-v3",
      });
    }
  }
  return entries;
}

let cachedIsolateApp: { fingerprint: string; app: Hono } | null = null;

async function getOrCreateWorkerApp(env: PairEdgeEnv): Promise<Hono | null> {
  const kid = env.RAT_SIGNING_KID;
  const ratPriv = env.RAT_SIGNING_PRIVATE_KEY_PKCS8_B64;
  const ratPub = env.RAT_SIGNING_PUBLIC_KEY_HEX;
  const vapidSub = env.VAPID_SUBJECT;
  const vapidPriv = env.VAPID_PRIVATE_KEY_PKCS8_B64;
  const vapidPub = env.VAPID_PUBLIC_KEY_B64URL;
  if (!kid || !ratPriv || !ratPub || !vapidSub || !vapidPriv || !vapidPub) {
    return null;
  }

  const fingerprint = `${kid}:${ratPub}:${vapidPub}:${env.RELAYS_JSON ?? ""}`;
  if (cachedIsolateApp !== null && cachedIsolateApp.fingerprint === fingerprint) {
    return cachedIsolateApp.app;
  }

  const [tokenSigner, vapidSigner] = await Promise.all([
    importEd25519Keypair(kid, ratPriv, ratPub),
    importVapidKeypair(vapidSub, vapidPriv, vapidPub),
  ]);
  const relays = parseRelaysEnv(env.RELAYS_JSON);
  const app = createPairEdgeApp({ tokenSigner, vapidSigner, relays });
  cachedIsolateApp = { fingerprint, app };
  return app;
}

export async function handleWorkerFetch(request: Request, env: PairEdgeEnv, ctx?: ExecutionContext): Promise<Response> {
  let app: Hono | null;
  try {
    app = await getOrCreateWorkerApp(env);
  } catch (err) {
    console.error("pair-edge configuration error", {
      message: err instanceof Error ? err.message : String(err),
    });
    return new Response(JSON.stringify({ error: "worker_configuration_invalid" }), {
      status: 503,
      headers: { "Content-Type": "application/json" },
    });
  }
  if (app === null) {
    return new Response(JSON.stringify({ error: "worker_not_configured" }), {
      status: 503,
      headers: { "Content-Type": "application/json" },
    });
  }
  return app.fetch(request, env, ctx);
}

const worker: ExportedHandler<PairEdgeEnv> = {
  fetch(request: Request, env: PairEdgeEnv, ctx: ExecutionContext): Promise<Response> {
    return handleWorkerFetch(request, env, ctx);
  },
};

export default worker;
