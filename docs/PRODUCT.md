# pair-transport product principles

`pair-transport` is the shared post-quantum peer pairing library, native helper binary (`pair-net-helper`, symlinkable as `baro-net-pair` or `oap-net-pair`), blind relay server (`pair-relay`), browser/PWA WASM client (`pair-wasm`), zero-CGO Go client (`go/pairclient`), and zero-knowledge Cloudflare Worker edge (`edge/pair-edge`) used by companion tools such as Baro and OAP.

## Core promise

- Post-quantum end-to-end encrypted peer transport (`iroh` strict `X25519MLKEM768` exclusive) over blind relays that never see plaintext traffic.
- Process-isolated helper (`pair-net-helper`) communicating locally over a `0600` Unix domain socket on Unix (or token-authenticated loopback TCP on other platforms) so consumers stay decoupled from async QUIC/relay internals.
- Local-only pairing confirmation (`403` on remote attempts) and capability-scoped grants (`BaroReadOnly` blocks remote config mutations unless elevated via `BaroRemoteConfig`; no remote scope ever grants `BaroShutdown`).
- Portable zero-CGO Go client (`CGO_ENABLED=0`, stdlib runtime deps only) and `wasm32-unknown-unknown` browser client (`pair-wasm`, which uses `iroh` and `iroh-relay`) sharing `pair-core` logic that stays free of `tokio`/`iroh`.

## Explicit non-goals

- Not a general-purpose VPN, proxy, or public file-hosting service.
- Not a plaintext relay, telemetry aggregator, or hosted prompt/diff store (`edge/pair-edge` `/v1/push` rejects plaintext payloads).
- Not a substitute for host OS user-account isolation.

## Quality and honesty bar

- Verify real local QUIC/UDS/relay connections in external integration tests (`crates/*/tests/`, `go/pairclient/pairclient_test.go`, `edge/pair-edge/tests/`).
- Measure and enforce `pair_wasm.wasm` size ceilings in both `./scripts/check` and CI.
- Never silently downgrade TLS from `X25519MLKEM768` to classical `X25519`, relax `unsafe_code = "deny"`, or bypass fail-closed `device-policy.jsonc` checks.
