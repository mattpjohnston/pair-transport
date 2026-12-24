#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_FILE="${SCRIPT_DIR}/pair-relay.service"

PROJECT=""
DOMAIN=""
ZONE="europe-west2-b"
INSTANCE="pair-relay-eu1"
RELAY_REGION="eu1"
QUIC_PORT="7842"
CERT_EMAIL=""
TOKEN_KEY=""
BINARY_PATH=""
MODE="dry-run"

usage() {
  cat <<'EOF'
Usage: provision-e2-micro.sh --project <GCP_PROJECT> --domain <RELAY_DOMAIN> [options]

Idempotently provisions 1x GCP e2-micro VM (Standard Network Tier) and firewall rules for
pair-relay (strict X25519MLKEM768 + iroh-relay-v3 with external certbot PEM certificates).
Defaults to --dry-run; pass --apply to execute live gcloud commands.

Required:
  --project <GCP_PROJECT>       Target GCP project ID
  --domain <RELAY_DOMAIN>       Relay FQDN (e.g. relay.example.com)

Options:
  --zone <GCP_ZONE>             GCP zone (default: europe-west2-b)
  --instance <INSTANCE_NAME>    Compute Engine VM name (default: pair-relay-eu1)
  --region <RELAY_REGION>       rat_v1 region claim verified by pair-relay (default: eu1)
  --quic-port <UDP_PORT>        iroh-relay 1.7.0 QAD UDP port (default: 7842)
  --cert-email <EMAIL>          Contact email printed in certbot issuance instructions (bare address, no mailto:)
  --token-key <KID:PUBKEY_HEX>  Trusted rat_v1 Ed25519 public key (kid:64-hex)
  --binary <PATH>               Local Linux x86_64 pair-relay binary to upload on --apply
  --dry-run                     Print commands and config without mutating GCP (default)
  --apply                       Execute provisioning commands against GCP
  -h, --help                    Show this help message
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      [[ $# -ge 2 ]] || die "--project requires a value"
      PROJECT="$2"
      shift 2
      ;;
    --domain)
      [[ $# -ge 2 ]] || die "--domain requires a value"
      DOMAIN="$2"
      shift 2
      ;;
    --zone)
      [[ $# -ge 2 ]] || die "--zone requires a value"
      ZONE="$2"
      shift 2
      ;;
    --instance)
      [[ $# -ge 2 ]] || die "--instance requires a value"
      INSTANCE="$2"
      shift 2
      ;;
    --region)
      [[ $# -ge 2 ]] || die "--region requires a value"
      RELAY_REGION="$2"
      shift 2
      ;;
    --quic-port)
      [[ $# -ge 2 ]] || die "--quic-port requires a value"
      QUIC_PORT="$2"
      shift 2
      ;;
    --cert-email|--acme-email)
      [[ $# -ge 2 ]] || die "$1 requires a value"
      CERT_EMAIL="$2"
      shift 2
      ;;
    --token-key)
      [[ $# -ge 2 ]] || die "--token-key requires a value"
      TOKEN_KEY="$2"
      shift 2
      ;;
    --binary)
      [[ $# -ge 2 ]] || die "--binary requires a value"
      BINARY_PATH="$2"
      shift 2
      ;;
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --apply)
      MODE="apply"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[[ -n "$PROJECT" ]] || die "--project is required"
[[ -n "$DOMAIN" ]] || die "--domain is required"
[[ -f "$UNIT_FILE" ]] || die "missing systemd unit template: $UNIT_FILE"

[[ "$PROJECT" =~ ^[a-z][a-z0-9-]{4,29}$ ]] || die "invalid GCP project ID: $PROJECT"
[[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] \
  || die "invalid relay domain FQDN: $DOMAIN"
[[ "$ZONE" =~ ^[a-z]+-[a-z0-9]+-[a-z]$ ]] || die "invalid GCP zone: $ZONE"
[[ "$INSTANCE" =~ ^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "invalid GCP instance name: $INSTANCE"
[[ "$RELAY_REGION" =~ ^[A-Za-z0-9_-]{1,16}$ ]] || die "invalid relay region: $RELAY_REGION"
if ! [[ "$QUIC_PORT" =~ ^[0-9]+$ ]] || (( QUIC_PORT < 1 || QUIC_PORT > 65535 )); then
  die "invalid --quic-port: $QUIC_PORT"
fi
if [[ -n "$CERT_EMAIL" ]]; then
  if ! [[ "$CERT_EMAIL" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
    die "invalid --cert-email (provide a bare email like ops@example.com without mailto: or whitespace)"
  fi
fi
if [[ -n "$TOKEN_KEY" ]] && ! [[ "$TOKEN_KEY" =~ ^[A-Za-z0-9._-]+:[0-9a-fA-F]{64}$ ]]; then
  die "invalid --token-key (expected <kid>:<64-hex-ed25519-pubkey>)"
fi
if [[ -n "$BINARY_PATH" && ! -f "$BINARY_PATH" ]]; then
  die "--binary path does not exist: $BINARY_PATH"
fi

GCP_REGION="${ZONE%-*}"
ADDRESS_NAME="${INSTANCE}-ip"
FIREWALL_RULE="allow-${INSTANCE}"
NETWORK_TAG="pair-relay"
DISPLAY_EMAIL="${CERT_EMAIL:-ops@example.invalid}"
ENV_TOKEN_KEY="${TOKEN_KEY:-k2026-12:REPLACE_WITH_64_HEX_ED25519_PUBLIC_KEY}"

print_cmd() {
  printf '  '
  printf '%q ' "$@"
  printf '\n'
}

render_env_file() {
  cat <<EOF
# Managed by deploy/gcp/provision-e2-micro.sh (chmod 0600, root:root)
RUST_LOG=info
PAIR_RELAY_REGION=${RELAY_REGION}
PAIR_RELAY_URL=https://${DOMAIN}/
PAIR_RELAY_TOKEN_KEY=${ENV_TOKEN_KEY}
PAIR_RELAY_HTTPS_BIND=0.0.0.0:443
PAIR_RELAY_HTTP_BIND=127.0.0.1:8080
PAIR_RELAY_QUIC_BIND=0.0.0.0:${QUIC_PORT}
PAIR_RELAY_METRICS_BIND=127.0.0.1:9090
# 180 GiB soft/hard watchdog cap under GCP Standard-tier 200 GiB/mo free regional egress.
PAIR_RELAY_MONTHLY_BUDGET_BYTES=193273528320
PAIR_RELAY_NIC_INTERFACE=ens4
PAIR_RELAY_TLS_RELOAD_SECS=3600
# Optional extra flags (e.g. "--token-key k2027-01:<hex> --allow-eid <owner_eid>").
PAIR_RELAY_EXTRA_ARGS=
EOF
}

if [[ "$MODE" == "dry-run" ]]; then
  cat <<EOF
=== pair-relay GCP Provisioning Plan (DRY RUN) ===
Project:        ${PROJECT}
Region / Zone:  ${GCP_REGION} / ${ZONE}
Instance:       ${INSTANCE} (e2-micro, Standard Network Tier, 10GB pd-standard)
Relay Domain:   ${DOMAIN}
Firewall:       ${FIREWALL_RULE} -> tcp:443,udp:${QUIC_PORT} (tag: ${NETWORK_TAG})
                (iroh-relay 1.7.0 uses TCP 443 for HTTPS /relay and UDP ${QUIC_PORT} for QAD)

1. Reserve regional Standard-tier static IP (${ADDRESS_NAME}):
EOF
  print_cmd gcloud compute addresses create "$ADDRESS_NAME" \
    --project="$PROJECT" \
    --region="$GCP_REGION" \
    --network-tier=STANDARD

  printf '\n2. Create/update VPC firewall rule (%s):\n' "$FIREWALL_RULE"
  print_cmd gcloud compute firewall-rules create "$FIREWALL_RULE" \
    --project="$PROJECT" \
    --direction=INGRESS \
    --action=ALLOW \
    --rules="tcp:443,udp:${QUIC_PORT}" \
    --source-ranges=0.0.0.0/0 \
    --target-tags="$NETWORK_TAG" \
    --description="Allow pair-relay strict PQ HTTPS (443) and iroh-relay QAD (UDP ${QUIC_PORT})"

  printf '\n3. Create e2-micro VM (%s):\n' "$INSTANCE"
  print_cmd gcloud compute instances create "$INSTANCE" \
    --project="$PROJECT" \
    --zone="$ZONE" \
    --machine-type=e2-micro \
    --image-family=debian-12 \
    --image-project=debian-cloud \
    --boot-disk-size=10GB \
    --boot-disk-type=pd-standard \
    --network-tier=STANDARD \
    --address="$ADDRESS_NAME" \
    --tags="$NETWORK_TAG" \
    --scopes=logging-write

  printf '\n4. Install systemd unit (%s) and /etc/pair-relay/env template:\n' "$UNIT_FILE"
  if [[ -n "$BINARY_PATH" ]]; then
    print_cmd gcloud compute scp --project="$PROJECT" --zone="$ZONE" \
      "$BINARY_PATH" "${INSTANCE}:/tmp/pair-relay"
  else
    printf '  # Build static Linux binary first: cargo build --release -p pair-relay --target x86_64-unknown-linux-musl\n'
    printf '  # Then pass --binary target/x86_64-unknown-linux-musl/release/pair-relay with --apply\n'
  fi
  print_cmd gcloud compute scp --project="$PROJECT" --zone="$ZONE" \
    "$UNIT_FILE" "${INSTANCE}:/tmp/pair-relay.service"

  printf '\nGenerated /etc/pair-relay/env preview:\n'
  render_env_file | sed 's/^/  /'

  cat <<EOF

5. Post-provision TLS & DNS steps (external certbot -> /etc/pair-relay/certs/):
   - Point DNS A record for ${DOMAIN} -> <STATIC_IP> (DNS-only / unproxied).
   - Issue cert on the VM via certbot DNS-01 (recommended; keeps TCP 80 closed) so pair-relay
     stays strictly X25519MLKEM768-only without talking classical TLS to Let's Encrypt ACME:
       sudo apt-get update && sudo apt-get install -y certbot python3-certbot-dns-cloudflare
       sudo certbot certonly --dns-cloudflare --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \\
         --agree-tos --non-interactive --email ${DISPLAY_EMAIL} -d ${DOMAIN} \\
         --deploy-hook '/usr/local/sbin/pair-relay-install-certs ${DOMAIN}'
   - Verify /etc/pair-relay/env has your real PAIR_RELAY_TOKEN_KEY.
   - Start relay: sudo systemctl enable --now pair-relay && sudo journalctl -u pair-relay -f
   - Dry-run complete. Re-run with --apply to execute against GCP.
EOF
  exit 0
fi

command -v gcloud >/dev/null 2>&1 || die "gcloud CLI is required for --apply"

printf '==> Ensuring static Standard-tier IP %s in %s...\n' "$ADDRESS_NAME" "$GCP_REGION"
if ! gcloud compute addresses describe "$ADDRESS_NAME" \
  --project="$PROJECT" --region="$GCP_REGION" >/dev/null 2>&1; then
  gcloud compute addresses create "$ADDRESS_NAME" \
    --project="$PROJECT" \
    --region="$GCP_REGION" \
    --network-tier=STANDARD
fi
STATIC_IP="$(gcloud compute addresses describe "$ADDRESS_NAME" \
  --project="$PROJECT" --region="$GCP_REGION" --format='value(address)')"
printf '    Static IP: %s\n' "$STATIC_IP"

printf '==> Ensuring firewall rule %s (tcp:443,udp:%s)...\n' "$FIREWALL_RULE" "$QUIC_PORT"
if gcloud compute firewall-rules describe "$FIREWALL_RULE" --project="$PROJECT" >/dev/null 2>&1; then
  gcloud compute firewall-rules update "$FIREWALL_RULE" \
    --project="$PROJECT" \
    --rules="tcp:443,udp:${QUIC_PORT}" \
    --source-ranges=0.0.0.0/0 \
    --target-tags="$NETWORK_TAG"
else
  gcloud compute firewall-rules create "$FIREWALL_RULE" \
    --project="$PROJECT" \
    --direction=INGRESS \
    --action=ALLOW \
    --rules="tcp:443,udp:${QUIC_PORT}" \
    --source-ranges=0.0.0.0/0 \
    --target-tags="$NETWORK_TAG" \
    --description="Allow pair-relay strict PQ HTTPS (443) and iroh-relay QAD (UDP ${QUIC_PORT})"
fi

printf '==> Ensuring e2-micro instance %s in %s...\n' "$INSTANCE" "$ZONE"
if ! gcloud compute instances describe "$INSTANCE" \
  --project="$PROJECT" --zone="$ZONE" >/dev/null 2>&1; then
  gcloud compute instances create "$INSTANCE" \
    --project="$PROJECT" \
    --zone="$ZONE" \
    --machine-type=e2-micro \
    --image-family=debian-12 \
    --image-project=debian-cloud \
    --boot-disk-size=10GB \
    --boot-disk-type=pd-standard \
    --network-tier=STANDARD \
    --address="$STATIC_IP" \
    --tags="$NETWORK_TAG" \
    --scopes=logging-write
fi

printf '==> Uploading systemd unit and environment template...\n'
ENV_TMP="$(mktemp)"
HOOK_TMP="$(mktemp)"
trap 'rm -f "$ENV_TMP" "$HOOK_TMP"' EXIT
chmod 0600 "$ENV_TMP"
render_env_file >"$ENV_TMP"

cat <<'EOF' >"$HOOK_TMP"
#!/usr/bin/env bash
set -euo pipefail
DOMAIN="${1:?domain argument required}"
LIVE_DIR="/etc/letsencrypt/live/${DOMAIN}"
install -d -m 0700 /etc/pair-relay/certs
install -m 0644 "${LIVE_DIR}/fullchain.pem" /etc/pair-relay/certs/fullchain.pem
install -m 0600 "${LIVE_DIR}/privkey.pem" /etc/pair-relay/certs/privkey.pem
if systemctl is-active --quiet pair-relay; then
  systemctl restart pair-relay
fi
EOF
chmod 0755 "$HOOK_TMP"

gcloud compute scp --project="$PROJECT" --zone="$ZONE" \
  "$UNIT_FILE" "${INSTANCE}:/tmp/pair-relay.service"
gcloud compute scp --project="$PROJECT" --zone="$ZONE" \
  "$ENV_TMP" "${INSTANCE}:/tmp/pair-relay.env.template"
gcloud compute scp --project="$PROJECT" --zone="$ZONE" \
  "$HOOK_TMP" "${INSTANCE}:/tmp/pair-relay-install-certs"

if [[ -n "$BINARY_PATH" ]]; then
  printf '==> Uploading pair-relay binary from %s...\n' "$BINARY_PATH"
  gcloud compute scp --project="$PROJECT" --zone="$ZONE" \
    "$BINARY_PATH" "${INSTANCE}:/tmp/pair-relay"
fi

REMOTE_INSTALL_SCRIPT='set -euo pipefail
sudo install -d -m 0750 /etc/pair-relay
sudo install -d -m 0700 /etc/pair-relay/certs
sudo install -m 0644 /tmp/pair-relay.service /etc/systemd/system/pair-relay.service
sudo install -m 0755 /tmp/pair-relay-install-certs /usr/local/sbin/pair-relay-install-certs
rm -f /tmp/pair-relay.service /tmp/pair-relay-install-certs
if [[ -f /tmp/pair-relay ]]; then
  sudo install -m 0755 /tmp/pair-relay /usr/local/bin/pair-relay
  rm -f /tmp/pair-relay
fi
if [[ ! -f /etc/pair-relay/env ]]; then
  sudo install -m 0600 /tmp/pair-relay.env.template /etc/pair-relay/env
  echo "Created /etc/pair-relay/env (verify PAIR_RELAY_TOKEN_KEY before starting pair-relay)."
else
  sudo install -m 0600 /tmp/pair-relay.env.template /etc/pair-relay/env.example
  echo "Preserved existing /etc/pair-relay/env (wrote latest template to /etc/pair-relay/env.example)."
fi
rm -f /tmp/pair-relay.env.template
sudo systemctl daemon-reload
'

gcloud compute ssh "$INSTANCE" --project="$PROJECT" --zone="$ZONE" \
  --command="$REMOTE_INSTALL_SCRIPT"

cat <<EOF

Provisioning complete for ${INSTANCE} (${STATIC_IP}).
Next steps:
  1. Create DNS A record: ${DOMAIN} -> ${STATIC_IP} (DNS-only / grey cloud; do NOT proxy TCP 443).
  2. Issue TLS cert via certbot DNS-01 (populates /etc/pair-relay/certs/{fullchain,privkey}.pem):
       gcloud compute ssh ${INSTANCE} --project=${PROJECT} --zone=${ZONE} \\
         --command='sudo apt-get update && sudo apt-get install -y certbot python3-certbot-dns-cloudflare'
     Then write scoped Cloudflare DNS API token to /etc/letsencrypt/cloudflare.ini (chmod 0600) and run:
       sudo certbot certonly --dns-cloudflare --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \\
         --agree-tos --non-interactive --email ${DISPLAY_EMAIL} -d ${DOMAIN} \\
         --deploy-hook '/usr/local/sbin/pair-relay-install-certs ${DOMAIN}'
  3. Confirm /usr/local/bin/pair-relay is installed and /etc/pair-relay/env has your real PAIR_RELAY_TOKEN_KEY.
  4. Enable and start pair-relay:
       gcloud compute ssh ${INSTANCE} --project=${PROJECT} --zone=${ZONE} \\
         --command='sudo systemctl enable --now pair-relay && sudo systemctl status pair-relay --no-pager'
EOF
