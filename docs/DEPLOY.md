# Deploying `pair-transport` (`pair-relay` on GCP + `pair-edge` on Cloudflare)

This runbook deploys the two stateless public components of `pair-transport`:

1. **`pair-relay` (GCP `e2-micro`, `europe-west2`)** — Embedded `iroh-relay 1.7.0` v3 server enforcing strict `X25519MLKEM768` TLS 1.3 (zero classical fallback), Ed25519 `rat_v1` token authentication, per-client RX rate limits (`512 KiB/s` steady / `2 MiB` burst), and monotonic 70% / 90% / 100% monthly egress cutoffs.
2. **`pair-edge` (Cloudflare Workers)** — Control plane serving `GET /v1/relays.json`, `POST /v1/relay-token` (Ed25519 proof-of-possession -> short-lived `rat_v1`), and `POST /v1/push` (zero-knowledge Ed25519-authenticated VAPID wake trigger).

Neither component ever sees plaintext peer data or holds pairing approval authority.

---

## 1. DNS Records

Replace `<domain>` with your finalized production domain (for example `example.com`).

| Record | Type | Target | Proxy Mode | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `relay.<domain>` | `A` (and optional `AAAA`) | GCP static Standard-tier IP | **DNS-only (unproxied / grey cloud)** | Required so `pair-relay` terminates strict `X25519MLKEM768` TLS on TCP `443` and serves QAD on UDP `7842` directly. |
| `pair.<domain>` | Workers Custom Domain | `pair-edge` Worker | Cloudflare-managed | Auto-provisions edge DNS and TLS for `/v1/relays.json`, `/v1/relay-token`, and `/v1/push`. |

---

## 2. Generate Signing & VAPID Keys

Run key generation inside a `0700` working directory with `umask 077` so private keys are never group/world-readable and never committed to git.

### 2.1 Ed25519 `rat_v1` Signing Keypair

```bash
umask 077
mkdir -p ./pair-deploy-keys && cd ./pair-deploy-keys

# Generate Ed25519 PKCS#8 private key
openssl genpkey -algorithm ED25519 -out rat-signing.pem

# Base64 PKCS#8 DER for Cloudflare Worker secret: RAT_SIGNING_PRIVATE_KEY_PKCS8_B64
openssl pkcs8 -topk8 -nocrypt -in rat-signing.pem -outform DER | base64 | tr -d '\n' > rat-signing.pkcs8.b64

# 32-byte raw public key hex for:
# - Cloudflare Worker var: RAT_SIGNING_PUBLIC_KEY_HEX
# - GCP pair-relay env:    PAIR_RELAY_TOKEN_KEY="k2026-12:<pubkey_hex>"
openssl pkey -in rat-signing.pem -pubout -outform DER | tail -c 32 | xxd -p -c 64 > rat-signing.pub.hex
cat rat-signing.pub.hex
```

### 2.2 P-256 VAPID Keypair (RFC 8292 Web Push)

```bash
# Generate P-256 private key in PKCS#8 PEM
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out vapid.pem

# Base64 PKCS#8 DER for Cloudflare Worker secret: VAPID_PRIVATE_KEY_PKCS8_B64
openssl pkcs8 -topk8 -nocrypt -in vapid.pem -outform DER | base64 | tr -d '\n' > vapid.pkcs8.b64

# 65-byte uncompressed P-256 public key (base64url, no padding) for:
# - Cloudflare Worker var: VAPID_PUBLIC_KEY_B64URL
openssl pkey -in vapid.pem -pubout -outform DER \
  | tail -c 65 \
  | base64 \
  | tr '+/' '-_' \
  | tr -d '=\n' > vapid.pub.b64url
cat vapid.pub.b64url
```

---

## 3. Build & Provision GCP `pair-relay` (`europe-west2` `e2-micro`)

### 3.1 Build Linux `pair-relay` Binary

```bash
# Static musl binary (preferred for minimal Debian 12 e2-micro)
rustup target add x86_64-unknown-linux-musl
cargo build --release -p pair-relay --target x86_64-unknown-linux-musl
```

### 3.2 Provision VM, Firewall & Hardened Systemd Unit

Preview all `gcloud` actions first (default `--dry-run`):

```bash
./deploy/gcp/provision-e2-micro.sh \
  --project "<GCP_PROJECT>" \
  --domain "relay.<domain>" \
  --zone "europe-west2-b" \
  --instance "pair-relay-eu1" \
  --region "eu1" \
  --cert-email "ops@<domain>" \
  --token-key "k2026-12:$(cat ./pair-deploy-keys/rat-signing.pub.hex)" \
  --binary target/x86_64-unknown-linux-musl/release/pair-relay \
  --dry-run
```

Apply once the plan looks right:

```bash
./deploy/gcp/provision-e2-micro.sh \
  --project "<GCP_PROJECT>" \
  --domain "relay.<domain>" \
  --zone "europe-west2-b" \
  --instance "pair-relay-eu1" \
  --region "eu1" \
  --cert-email "ops@<domain>" \
  --token-key "k2026-12:$(cat ./pair-deploy-keys/rat-signing.pub.hex)" \
  --binary target/x86_64-unknown-linux-musl/release/pair-relay \
  --apply
```

### 3.3 Issue & Auto-Renew TLS Certificates via External `certbot`

> **Why external `certbot` instead of built-in ACME:** `pair-relay` pins `strict_pq_provider()` (`X25519MLKEM768` exclusively, zero classical fallback). Because `iroh-relay 1.7.0` reuses the server `CryptoProvider` for its embedded ACME client and Let's Encrypt's ACME API endpoint (`acme-v02.api.letsencrypt.org`) does not currently negotiate `X25519MLKEM768`, production deployments obtain certificates via external `certbot` (DNS-01 recommended — keeps TCP 80 closed) and pass them to `pair-relay` via `--tls-cert-pem` / `--tls-key-pem` (`RelayTlsMode::ReloadingPem`), keeping 100% of relay HTTPS and QAD handshakes strictly `X25519MLKEM768`.

1. Create the DNS `A` record (`relay.<domain>` -> GCP static IP, **DNS-only**).
2. SSH into `pair-relay-eu1`, install `certbot` + Cloudflare DNS plugin, create a zone-scoped Cloudflare DNS API token in `/etc/letsencrypt/cloudflare.ini` (`chmod 0600`), and issue the cert:
   ```bash
   sudo apt-get update && sudo apt-get install -y certbot python3-certbot-dns-cloudflare
   sudo sh -c 'umask 077 && printf "dns_cloudflare_api_token = %s\n" "<CF_DNS_API_TOKEN>" > /etc/letsencrypt/cloudflare.ini'
   sudo certbot certonly \
     --dns-cloudflare \
     --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \
     --agree-tos --non-interactive \
     --email "ops@<domain>" \
     -d "relay.<domain>" \
     --deploy-hook '/usr/local/sbin/pair-relay-install-certs relay.<domain>'
   ```
   `/usr/local/sbin/pair-relay-install-certs` installs `/etc/pair-relay/certs/fullchain.pem` (`0644`) and `/etc/pair-relay/certs/privkey.pem` (`0600`, root-only) and gracefully restarts `pair-relay` on renewal (`systemd` passes both files safely via `LoadCredential=` to `DynamicUser=yes`).
3. Enable and start `pair-relay`:
   ```bash
   sudo systemctl enable --now pair-relay
   sudo journalctl -u pair-relay -n 50 --no-pager
   ```

**Port & Hardening Notes:**
- Firewall opens **TCP `443`** (strict PQ HTTPS `/relay` WebSocket) and **UDP `7842`** (`iroh-relay 1.7.0` QUIC Address Discovery; `iroh 1.7.0` replaced legacy STUN UDP `3478` with QAD on UDP `7842`).
- Prometheus metrics bind strictly to `127.0.0.1:9090` (never public).
- `deploy/gcp/pair-relay.service` runs under `DynamicUser=yes`, `LoadCredential=` (zero world/group access to `privkey.pem`), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `MemoryMax=512M`, and `CAP_NET_BIND_SERVICE` only.

### 3.4 GCP Egress Budget Guards (70% / 90% / 100%)

- Provisioning pins `--network-tier=STANDARD`, which provides **200 GiB/month** free outbound egress per region on GCP (note: `europe-west2` is billed `e2-micro` compute vs Always Free US regions `us-west1`/`us-central1`/`us-east1`).
- `pair-relay` enforces a monotonic in-process watchdog (`PAIR_RELAY_MONTHLY_BUDGET_BYTES=193273528320`, 180 GiB, combining `iroh-relay` `bytes_sent` and Linux NIC `ens4` `tx_bytes`):
  - **70% (126 GiB):** Logs structured alert warning.
  - **90% (162 GiB):** Automatically throttles per-client RX rate limit down to `64 KiB/s` (`128 KiB` burst).
  - **100% (180 GiB):** Rejects new non-allowlisted `bootstrap` clients while preserving any `--allow-eid` owner endpoints (add via `PAIR_RELAY_EXTRA_ARGS="--allow-eid <owner_eid>"` in `/etc/pair-relay/env`).
- Pair this with a GCP Billing Budget alert at 50% / 80% / 100% of your monthly cap in the GCP Console.

---

## 4. Deploy Cloudflare `pair-edge` Worker

### 4.1 Provision Worker Secrets (One-Time / Rotation)

```bash
pnpm --dir edge/pair-edge exec wrangler secret put RAT_SIGNING_PRIVATE_KEY_PKCS8_B64 < ./pair-deploy-keys/rat-signing.pkcs8.b64
pnpm --dir edge/pair-edge exec wrangler secret put VAPID_PRIVATE_KEY_PKCS8_B64 < ./pair-deploy-keys/vapid.pkcs8.b64
```

### 4.2 Dry-Run & Deploy

```bash
./deploy/cloudflare/deploy-edge.sh \
  --domain "pair.<domain>" \
  --relay-domain "relay.<domain>" \
  --vapid-subject "mailto:ops@<domain>" \
  --rat-kid "k2026-12" \
  --rat-pubkey-hex "$(cat ./pair-deploy-keys/rat-signing.pub.hex)" \
  --vapid-pubkey-b64url "$(cat ./pair-deploy-keys/vapid.pub.b64url)" \
  --dry-run
```

Re-run with `--apply` once verified, then attach `pair.<domain>` as a Cloudflare Workers Custom Domain. Delete `./pair-deploy-keys/` once secrets are safely backed up in your password manager / secret store.

---

## 5. Post-Deploy `X25519MLKEM768` Smoke Verification

### 5.1 Edge Directory & Key Consistency

```bash
curl -fsS "https://pair.<domain>/v1/relays.json" | jq .
```

Verify `min_protocol_version == "iroh-relay-v3"`, `relays[0].url == "https://relay.<domain>/"`, and `signing_keys[0].pubkey_hex` matches `PAIR_RELAY_TOKEN_KEY` on GCP.

### 5.2 Strict Post-Quantum TLS Handshake Check (OpenSSL 3.5+)

```bash
# MUST succeed with X25519MLKEM768 negotiated:
openssl s_client -connect "relay.<domain>:443" -servername "relay.<domain>" \
  -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E 'Protocol|Peer temp key|Negotiated TLS1.3 group|Verify return code'

# MUST FAIL handshake (classical-only X25519 has zero fallback):
! openssl s_client -connect "relay.<domain>:443" -servername "relay.<domain>" \
  -tls1_3 -groups X25519 </dev/null 2>&1
```

### 5.3 Safe Local Helper Token Loading

Run `pair-net-helper` without exposing `rat_v1` tokens in `/proc/<pid>/cmdline`:

```bash
# Option A: 0600 regular file (O_NOFOLLOW enforced)
pair-net-helper \
  --uds-path /run/user/$(id -u)/pair-helper.sock \
  --state-dir ~/.local/state/pair-helper \
  --relay-url "https://relay.<domain>/" \
  --relay-auth-token-file /run/user/$(id -u)/pair-relay.token

# Option B: Environment variable
PAIR_RELAY_TOKEN="rat_v1...." pair-net-helper \
  --uds-path /run/user/$(id -u)/pair-helper.sock \
  --state-dir ~/.local/state/pair-helper \
  --relay-url "https://relay.<domain>/" \
  --relay-auth-token-env PAIR_RELAY_TOKEN
```

---

## 6. Zero-Downtime `rat_v1` Key Rotation

1. Generate a new Ed25519 keypair with kid `k2027-01`.
2. Add `PAIR_RELAY_EXTRA_ARGS="--token-key k2027-01:<new_pubkey_hex>"` in `/etc/pair-relay/env` and run `sudo systemctl restart pair-relay`.
3. Update `RAT_SIGNING_PRIVATE_KEY_PKCS8_B64` secret and re-deploy `pair-edge` with `--rat-kid k2027-01 --rat-pubkey-hex <new_pubkey_hex>`.
4. After 20 minutes (past the 15-minute native `rat_v1` TTL), promote `k2027-01` to `PAIR_RELAY_TOKEN_KEY`, remove the old key from `PAIR_RELAY_EXTRA_ARGS`, and restart `pair-relay`.
