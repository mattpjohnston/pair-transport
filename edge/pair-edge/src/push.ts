/**
 * Zero-knowledge VAPID Web Push trigger validator and dispatcher.
 *
 * Strictly rejects any payload carrying plaintext prompts, diffs, source code, terminal output,
 * secrets, or unknown fields, enforces Ed25519 caller authentication, and restricts outbound
 * push URLs strictly to recognized Web Push provider hosts (preventing HTTPS SSRF).
 */

import { isRecord, signVapidJwt, type VapidKeypair } from "./crypto.ts";

export type WakeEventType = "gate_pending" | "run_finished" | "pair_request";

const ALLOWED_TOP_LEVEL_KEYS = new Set<string>(["auth", "subscription", "host_label", "event", "run_hint"]);

const ALLOWED_AUTH_KEYS = new Set<string>(["eid", "ts", "nonce", "sig"]);

const ALLOWED_SUBSCRIPTION_KEYS = new Set<string>(["endpoint"]);

const ALLOWED_PUSH_EXACT_HOSTS = new Set<string>([
  "fcm.googleapis.com",
  "updates.push.services.mozilla.com",
  "web.push.apple.com",
  "jmt17.google.com",
]);

const ALLOWED_PUSH_HOST_SUFFIXES = [".push.apple.com", ".notify.windows.com"];

const FORBIDDEN_PLAINTEXT_KEYS = new Set<string>([
  "prompt",
  "prompts",
  "diff",
  "diffs",
  "code",
  "source",
  "stdout",
  "stderr",
  "output",
  "message",
  "body",
  "content",
  "text",
  "patch",
  "file",
  "files",
  "command",
  "secret",
  "token",
  "join_token",
]);

export interface PushAuthProof {
  readonly eid: string;
  readonly ts: number;
  readonly nonce: string;
  readonly sig: string;
}

export interface ValidatedWakeTrigger {
  readonly auth: PushAuthProof;
  readonly endpoint: string;
  readonly audienceOrigin: string;
  readonly host_label: string;
  readonly event: WakeEventType;
  readonly run_hint: string;
}

export type ValidationResult =
  | { readonly ok: true; readonly trigger: ValidatedWakeTrigger }
  | { readonly ok: false; readonly error: string };

export interface PushDispatchRequest {
  readonly endpoint: string;
  readonly vapidAuthorization: string;
  readonly ttlSecs: number;
  readonly bodyJson: string;
}

export type PushDispatcher = (req: PushDispatchRequest) => Promise<{ ok: boolean; status: number }>;

function parseWakeEventType(raw: unknown): WakeEventType | null {
  if (raw === "gate_pending" || raw === "run_finished" || raw === "pair_request") {
    return raw;
  }
  return null;
}

export function isAllowedPushProviderHost(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  // Reject IPv4/IPv6 literals outright.
  if (lower.includes(":") || /^\d+(\.\d+){3}$/.test(lower)) {
    return false;
  }
  if (ALLOWED_PUSH_EXACT_HOSTS.has(lower)) {
    return true;
  }
  return ALLOWED_PUSH_HOST_SUFFIXES.some((suffix) => lower.length > suffix.length && lower.endsWith(suffix));
}

export function validateZeroKnowledgePushPayload(raw: unknown): ValidationResult {
  const forbidden = findForbiddenKeyRecursive(raw);
  if (forbidden !== null) {
    return {
      ok: false,
      error: `zero-knowledge violation: forbidden plaintext field "${forbidden}" is not permitted in /v1/push`,
    };
  }

  if (!isRecord(raw)) {
    return { ok: false, error: "push payload must be a JSON object" };
  }

  for (const key of Object.keys(raw)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      return {
        ok: false,
        error: `unknown field "${key}" rejected by strict zero-knowledge push schema`,
      };
    }
  }

  const authRaw = raw["auth"];
  if (!isRecord(authRaw)) {
    return { ok: false, error: "auth object with Ed25519 endpoint proof is required" };
  }
  for (const key of Object.keys(authRaw)) {
    if (!ALLOWED_AUTH_KEYS.has(key)) {
      return { ok: false, error: `unknown auth field "${key}" rejected` };
    }
  }
  const eid = authRaw["eid"];
  const ts = authRaw["ts"];
  const nonce = authRaw["nonce"];
  const sig = authRaw["sig"];
  if (typeof eid !== "string" || !/^[0-9a-fA-F]{64}$/.test(eid)) {
    return { ok: false, error: "auth.eid must be 64 hex characters" };
  }
  if (typeof ts !== "number" || !Number.isInteger(ts) || ts <= 0) {
    return { ok: false, error: "auth.ts must be a positive Unix timestamp integer" };
  }
  if (typeof nonce !== "string" || nonce.length < 8 || nonce.length > 64 || !/^[\x21-\x7e]+$/.test(nonce)) {
    return { ok: false, error: "auth.nonce must be 8..64 printable ASCII characters" };
  }
  if (typeof sig !== "string" || sig.length === 0 || sig.length > 128) {
    return { ok: false, error: "auth.sig must be a base64url Ed25519 signature" };
  }

  const subRaw = raw["subscription"];
  if (!isRecord(subRaw)) {
    return { ok: false, error: "subscription object is required" };
  }
  for (const key of Object.keys(subRaw)) {
    if (!ALLOWED_SUBSCRIPTION_KEYS.has(key)) {
      return {
        ok: false,
        error: `unknown subscription field "${key}" rejected by zero-knowledge push schema`,
      };
    }
  }
  const endpoint = subRaw["endpoint"];
  if (typeof endpoint !== "string" || endpoint.length === 0 || endpoint.length > 512) {
    return { ok: false, error: "subscription.endpoint must be a non-empty HTTPS URL" };
  }

  let audienceOrigin: string;
  try {
    const parsed = new URL(endpoint);
    if (parsed.protocol !== "https:") {
      return { ok: false, error: "subscription.endpoint must use https://" };
    }
    if (parsed.username !== "" || parsed.password !== "" || parsed.port !== "") {
      return { ok: false, error: "subscription.endpoint must not include credentials or custom port" };
    }
    if (!isAllowedPushProviderHost(parsed.hostname)) {
      return {
        ok: false,
        error: `subscription.endpoint host "${parsed.hostname}" is not an allowed Web Push provider`,
      };
    }
    audienceOrigin = parsed.origin;
  } catch {
    return { ok: false, error: "subscription.endpoint is not a valid URL" };
  }

  const hostLabel = raw["host_label"];
  if (
    typeof hostLabel !== "string" ||
    hostLabel.length === 0 ||
    hostLabel.length > 32 ||
    !/^[A-Za-z0-9._ -]+$/.test(hostLabel)
  ) {
    return {
      ok: false,
      error: "host_label must be 1..32 safe label characters",
    };
  }

  const event = parseWakeEventType(raw["event"]);
  if (event === null) {
    return {
      ok: false,
      error: "event must be one of gate_pending, run_finished, pair_request",
    };
  }

  const runHint = raw["run_hint"];
  if (typeof runHint !== "string" || runHint.length === 0 || runHint.length > 64 || !/^[A-Za-z0-9_-]+$/.test(runHint)) {
    return {
      ok: false,
      error: "run_hint must be an opaque 1..64 char identifier (alphanumeric, -, _)",
    };
  }

  return {
    ok: true,
    trigger: {
      auth: {
        eid: eid.toLowerCase(),
        ts,
        nonce,
        sig,
      },
      endpoint,
      audienceOrigin,
      host_label: hostLabel,
      event,
      run_hint: runHint,
    },
  };
}

function findForbiddenKeyRecursive(value: unknown, depth = 0): string | null {
  if (depth > 8 || typeof value !== "object" || value === null) {
    return null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findForbiddenKeyRecursive(item, depth + 1);
      if (found !== null) {
        return found;
      }
    }
    return null;
  }
  if (!isRecord(value)) {
    return null;
  }
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_PLAINTEXT_KEYS.has(k.toLowerCase())) {
      return k;
    }
    const nested = findForbiddenKeyRecursive(v, depth + 1);
    if (nested !== null) {
      return nested;
    }
  }
  return null;
}

export async function dispatchVapidWake(
  vapid: VapidKeypair,
  trigger: ValidatedWakeTrigger,
  nowSecs: number,
  dispatcher: PushDispatcher = defaultFetchPushDispatcher,
): Promise<{ ok: boolean; status: number; vapidAuthorization: string }> {
  const jwt = await signVapidJwt(vapid, trigger.audienceOrigin, nowSecs + 300);
  const vapidAuthorization = `vapid t=${jwt}, k=${vapid.publicKeyBase64Url}`;
  const bodyJson = JSON.stringify({
    host_label: trigger.host_label,
    event: trigger.event,
    run_hint: trigger.run_hint,
  });
  const res = await dispatcher({
    endpoint: trigger.endpoint,
    vapidAuthorization,
    ttlSecs: 300,
    bodyJson,
  });
  return {
    ok: res.ok,
    status: res.status,
    vapidAuthorization,
  };
}

export async function defaultFetchPushDispatcher(req: PushDispatchRequest): Promise<{ ok: boolean; status: number }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(req.endpoint, {
      method: "POST",
      headers: {
        Authorization: req.vapidAuthorization,
        TTL: String(req.ttlSecs),
        "Content-Type": "application/json",
      },
      body: req.bodyJson,
      signal: controller.signal,
    });
    await res.body?.cancel();
    return { ok: res.ok, status: res.status };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return { ok: false, status: 504 };
    }
    return { ok: false, status: 502 };
  } finally {
    clearTimeout(timer);
  }
}
