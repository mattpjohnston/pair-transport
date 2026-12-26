# AGENTS.md

Repository instructions for `pair-transport`.

## Scope & Architecture Boundaries

- Keep `crates/pair-core` free of async runtimes (`tokio`, `iroh`) so it stays fast, deterministic, and portable across native targets and `wasm32-unknown-unknown`.
- Never relax `strict_pq_provider()` (`X25519MLKEM768` exclusive) or `[workspace.lints.rust] unsafe_code = "deny"`.
- Never weaken local-only pairing confirmation (`403` on remote attempts), `BaroReadOnly` capability filtering (blocks remote `Shutdown`), fail-closed `device-policy.jsonc` checks, or `0600` symlink-safe persistence.
- Keep `go/pairclient` strictly `CGO_ENABLED=0` with standard-library runtime dependencies only.
- Keep `edge/pair-edge` `/v1/push` strictly zero-knowledge (no plaintext prompt, diff, source, stdout/stderr, or secret fields).

## Docs & Threat Model

Read [docs/PRODUCT.md](docs/PRODUCT.md), [docs/DESIGN.md](docs/DESIGN.md), and [docs/SECURITY.md](docs/SECURITY.md) for product scope, protocol ergonomics, and the full threat model.

## Verification

Run the single canonical repository gate before committing (CI additionally runs `gitleaks`, `cargo deny`, `cargo machete`, `go mod tidy -diff`, `govulncheck`, `knip`, and `pnpm audit`):

```bash
./scripts/check
```

On shared workstations, run heavy Rust/Go builds inside `bg-compute`:

```bash
bg-compute env CARGO_BUILD_JOBS=2 ./scripts/check
```

## Test Layout

- Rust tests live in external integration test suites under `crates/*/tests/` exercising public APIs and live local QUIC/UDS/relay connections.
- Go tests live in external test package `package pairclient_test` (`go/pairclient/pairclient_test.go`), verified with `CGO_ENABLED=0` build and `go test -race ./...`.
- TypeScript Worker tests live under `edge/pair-edge/tests/` (never colocated under `src/`), verified with `tsc --noEmit`, `oxlint --type-aware --deny-warnings .`, `oxfmt --check .`, and `vitest run`.
