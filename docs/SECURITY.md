# pair-transport security and threat model

`pair-transport` establishes post-quantum authenticated peer channels across untrusted relays and an edge push Worker while enforcing capability limits and local-only approval on the host.

## In-scope threats and boundaries

- **Compromised relay VM (`root`):** Relays terminate only outer transport and forward end-to-end encrypted `X25519MLKEM768` streams; they must not decrypt peer traffic or forge peer identities.
- **Compromised edge Worker (`edge/pair-edge`):** `/v1/push` carries minimal wake metadata (`host_label`, `event`, `run_hint`) and must never carry plaintext prompts, diffs, source code, stdout/stderr, or secrets. `RAT_SIGNING_PRIVATE_KEY_PKCS8_B64` and `VAPID_PRIVATE_KEY_PKCS8_B64` live strictly in Worker secrets.
- **MITM and TLS downgrade:** `strict_pq_provider()` enforces `X25519MLKEM768` exclusively; classical `X25519` downgrade and pairing interception are rejected.
- **Token replay and race conditions:** Stolen `rat_v1` tokens replayed by a different `EndpointId` are rejected; single-use `join_token` races permit at most one pairing claim.
- **Remote privilege escalation:** Local-only pairing confirmation returns `403` on remote attempts; `BaroReadOnly` capability filtering blocks remote config mutations, and no remote scope grants `BaroShutdown`.
- **Local file tampering and memory safety:** `device-policy.jsonc` rejects symlinks, group/world-writable files (`mode & 0o022`), and malformed content (accepting root-owned `0644`, and defaulting to `default_workstation()` when missing); `identity.key` enforces owner-only `0600` and non-symlink checks (generated when missing); `[workspace.lints.rust] unsafe_code = "deny"` applies workspace-wide.
- **Relay abuse:** Rate/authorization controls bound internet freeloaders attempting relay bandwidth exhaustion.
- **Supply chain:** CI runs `gitleaks`, `cargo deny --all-features check`, `cargo machete`, `go mod tidy -diff`, `govulncheck`, `knip`, and `pnpm audit --prod --audit-level=high`.

## Out of scope

- Compromised local OS user account with direct access to the local `0600` UDS socket and `0600` `identity.key` on the host workstation.

## Reporting

Report security issues privately to the repository owner without attaching `identity.key`, `rat_v1` tokens, `join_token` values, or Worker signing keys.
