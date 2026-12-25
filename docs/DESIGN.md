# pair-transport design principles

`pair-transport` is a protocol, helper binary, library, and edge Worker consumed by host applications and operators running `pair-net-helper` (symlinkable as `baro-net-pair` or `oap-net-pair`), `pair-relay`, `go/pairclient`, `pair-wasm`, and `edge/pair-edge`.

## Protocol and API ergonomics

- Keep `crates/pair-core` synchronous, deterministic, and free of async runtimes (`tokio`, `iroh`) so native targets and `wasm32-unknown-unknown` share the exact policy and framing rules.
- Expose predictable local IPC (UDS on Unix, token-authenticated loopback TCP elsewhere) and CLI errors with stable close reasons preserved across reconnects and revocations (including `pair-net-helper --version`).
- Keep `go/pairclient` strictly `CGO_ENABLED=0` with standard-library runtime dependencies only so Go consumers keep reproducible static builds.
- Keep `edge/pair-edge` `/v1/push` minimal and strictly zero-knowledge (minimal wake metadata only: `host_label`, `event`, and `run_hint`; no plaintext prompts, diffs, source, stdout/stderr, or secrets).

## Failure semantics

- Fail closed on symlinked, group/world-writable, or malformed `device-policy.jsonc` (when missing, `device-policy.jsonc` defaults to `default_workstation()` with remote pairing enabled and all scopes allowed) and symlinked or non-owner-only `identity.key` (when missing, `identity.key` is generated).
- Return `403` on remote pairing confirmation attempts, block remote config writes under `BaroReadOnly`, and never grant `BaroShutdown` to any remote scope.
- Reject classical-only TLS downgrade attempts explicitly rather than negotiating a weaker cipher suite.

## Unacceptable friction

- Silent fallback from `X25519MLKEM768` to classical `X25519`.
- Dropped revocation close reasons across the UDS helper boundary.
- Undocumented growth in `pair_wasm.wasm` or unnecessary runtime dependencies in `pair-core` / `go/pairclient`.
