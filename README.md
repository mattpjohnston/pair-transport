# pair-transport

Shared local-first, strictly post-quantum (`X25519MLKEM768`) peer-to-peer pairing transport built on `iroh 1.7.0` and `iroh-relay 1.7.0`.

Designed to power both **Baro** (`baro-net-pair`) and **Open Agent Platform** (`oap-net-pair` + `go/pairclient` + `pair-wasm`) while keeping **Cede** 100% network-free.

## Workspace Layout

| Path | Role |
| :--- | :--- |
| `crates/pair-core` | Pure-Rust primitives (zero async runtime, native + `wasm32`): Ed25519 identity (`0600` symlink-safe), `strict_pq_provider()` (`X25519MLKEM768` only), compact `pair-invite/1:` + `#fragment` + TTY-checked ANSI QR, HKDF-SHA256 TLS EKM 6-digit SAS, crash-safe `PendingJoin` & idempotent host reservation, fail-closed `device-policy.jsonc`, scoped `PeerGrant` (`trusted_peers.json`), Ed25519 `rat_v1` relay tokens, and single connection supervisor state machine. |
| `crates/pair-relay` | Embedded `iroh-relay 1.7.0` v3 server with strict `X25519MLKEM768` TLS, `min_protocol_version = "iroh-relay-v3"` + `relay_urls` replay protection, `ClientRateLimit` (`512 KiB/s` steady, `2 MiB` burst default), tuned key cache (`65_536`), custom `AccessControl` verifying `rat_v1` + `EndpointId` binding + per-EID concurrency cap (`<= 2`) + live `Clients::disconnect`, and 70%/90%/100% egress budget watchdog. |
| `crates/pair-helper` | Process-isolated daemon (`pair-net-helper`, symlinkable as `baro-net-pair` & `oap-net-pair`): local `0600` UDS control & raw stream splice, zero outbound connections when idle, strictly local-only pairing confirmation (`403` remote rejection), `iroh 1.7.0` (`strict_pq_provider()`), `netwatch` hooks, opt-in LAN mDNS (`iroh-mdns-address-lookup`), and strict capability filtering (`BaroReadOnly` blocks `Shutdown`). |
| `crates/pair-wasm` | `wasm32-unknown-unknown` cdylib (`iroh 1.7.0`, `default-features = false`, `tls-ring-ml-kem`) connecting browser/phone PWAs over `wss://` (`?token=rat_v1`) with strict PQ QUIC and 6-digit TLS EKM SAS. |
| `go/pairclient` | Zero-CGO (`CGO_ENABLED=0`) Go package speaking to `pair-net-helper` over local UDS, providing `DialContext(ctx, network, addr)` compatible with `net/http.Transport` and `coder/websocket`, plus fail-closed `device-policy.jsonc` / `ErrNotSupported` degradation. |
| `edge/pair-edge` | Cloudflare Worker (TypeScript + Hono + pnpm + Vitest) serving `/v1/relay-token`, `/v1/relays.json`, and zero-knowledge VAPID `/v1/push`. |

## Security Properties

- **Strict Post-Quantum Everywhere:** `pair-core::pq::strict_pq_provider()` pins pure-Rust `noq::crypto::rustls::X25519MLKEM768` with zero classical fallback. Classical-only (`X25519`) clients are hard-rejected at the TLS 1.3 handshake by both `pair-helper` and `pair-relay`.
- **Zero-Trust Relays:** Inner QUIC TLS 1.3 terminates strictly between paired endpoints. Compromising both `pair-relay` and `pair-edge` yields zero plaintext and cannot approve or forge device grants.
- **Strictly Local Approval:** Pairing confirmations succeed only over the local `0600` Unix domain socket; remote confirmation attempts receive `403 permission_denied`.
- **Fail-Closed Device Policy:** `device-policy.jsonc` rejects symlinks, group/world-writable files (`mode & 0o022 != 0`), unknown fields, and invalid types by disabling remote pairing cleanly.
- **Zero Outbound When Idle:** `pair-net-helper` does not bring an `iroh::Endpoint` online until pairing opens, a join/dial runs, or active trusted peers exist, and shuts it down once all peers are revoked.

## Running Checks Locally

```bash
./scripts/check
```

## License

Dual-licensed under `MIT OR Apache-2.0`. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
