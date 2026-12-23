/**
 * Bounded, subnet-bucketed sliding window rate limiter with canonical IPv4 /24 & IPv6 /48 keys.
 */

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly retryAfterSecs: number;
}

const DEFAULT_MAX_BUCKETS = 10_000;

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(
    private readonly maxRequests: number,
    private readonly windowSecs: number,
    private readonly maxBuckets: number = DEFAULT_MAX_BUCKETS,
  ) {}

  check(clientIp: string, nowSecs: number): RateLimitDecision {
    const key = normalizeSubnetKey(clientIp);
    const cutoff = nowSecs - this.windowSecs;

    if (!this.buckets.has(key) && this.buckets.size >= this.maxBuckets) {
      this.evictStaleOrOldest(cutoff);
    }

    const existing = this.buckets.get(key) ?? [];
    const active = existing.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? nowSecs;
      const retryAfter = Math.max(1, oldest + this.windowSecs - nowSecs);
      this.buckets.delete(key);
      this.buckets.set(key, active);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSecs: retryAfter,
      };
    }

    active.push(nowSecs);
    // Refresh insertion order for LRU eviction.
    this.buckets.delete(key);
    this.buckets.set(key, active);
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - active.length),
      retryAfterSecs: 0,
    };
  }

  size(): number {
    return this.buckets.size;
  }

  private evictStaleOrOldest(cutoff: number): void {
    for (const [k, timestamps] of this.buckets) {
      const latest = timestamps[timestamps.length - 1];
      if (latest === undefined || latest <= cutoff) {
        this.buckets.delete(k);
      }
    }
    while (this.buckets.size >= this.maxBuckets) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.buckets.delete(oldestKey);
    }
  }
}

export function normalizeSubnetKey(ip: string): string {
  const trimmed =
    ip
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, "")
      .split("%")[0] ?? "";
  if (trimmed.includes(":")) {
    const expanded = expandIpv6Hextets(trimmed);
    if (expanded !== null) {
      // Detect IPv4-mapped IPv6 (::ffff:a.b.c.d -> 0000:0000:0000:0000:0000:ffff:wxyz:uvst)
      if (
        expanded[0] === 0 &&
        expanded[1] === 0 &&
        expanded[2] === 0 &&
        expanded[3] === 0 &&
        expanded[4] === 0 &&
        expanded[5] === 0xffff
      ) {
        const hi = expanded[6] ?? 0;
        const lo = expanded[7] ?? 0;
        return `v4:${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.0/24`;
      }
      const h0 = (expanded[0] ?? 0).toString(16).padStart(4, "0");
      const h1 = (expanded[1] ?? 0).toString(16).padStart(4, "0");
      const h2 = (expanded[2] ?? 0).toString(16).padStart(4, "0");
      return `v6:${h0}:${h1}:${h2}::/48`;
    }
  }

  const ipv4 = parseIpv4Octets(trimmed);
  if (ipv4 !== null) {
    return `v4:${ipv4[0]}.${ipv4[1]}.${ipv4[2]}.0/24`;
  }
  return `raw:${trimmed || "unknown"}`;
}

function parseIpv4Octets(input: string): [number, number, number, number] | null {
  const parts = input.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) {
      return null;
    }
    nums.push(n);
  }
  const [a, b, c, d] = nums;
  if (a === undefined || b === undefined || c === undefined || d === undefined) {
    return null;
  }
  return [a, b, c, d];
}

function parseIpv6Groups(segment: string): number[] | null {
  if (segment === "") {
    return [];
  }
  const out: number[] = [];
  for (const g of segment.split(":")) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) {
      return null;
    }
    out.push(Number.parseInt(g, 16));
  }
  return out;
}

function expandIpv6Hextets(raw: string): number[] | null {
  // Handle embedded IPv4 suffix (e.g., ::ffff:198.51.100.10)
  let normalized = raw;
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Octets(normalized.slice(lastColon + 1));
    if (v4 === null) {
      return null;
    }
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleParts = normalized.split("::");
  if (doubleParts.length > 2) {
    return null;
  }

  if (doubleParts.length === 1) {
    const groups = parseIpv6Groups(doubleParts[0] ?? "");
    return groups !== null && groups.length === 8 ? groups : null;
  }

  const left = parseIpv6Groups(doubleParts[0] ?? "");
  const right = parseIpv6Groups(doubleParts[1] ?? "");
  if (left === null || right === null || left.length + right.length > 7) {
    return null;
  }
  const missing = 8 - left.length - right.length;
  return [...left, ...Array.from<number>({ length: missing }).fill(0), ...right];
}
