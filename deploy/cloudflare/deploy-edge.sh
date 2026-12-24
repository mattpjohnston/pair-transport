#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
EDGE_DIR="${REPO_ROOT}/edge/pair-edge"

PAIR_DOMAIN=""
RELAY_DOMAIN=""
VAPID_SUBJECT=""
RAT_KID="k2026-12"
RAT_PUBKEY_HEX=""
VAPID_PUBKEY_B64URL=""
RELAY_REGION="eu1"
QUIC_PORT="7842"
SKIP_CHECKS=0
MODE="dry-run"

REQUIRED_SECRETS=(
  "RAT_SIGNING_PRIVATE_KEY_PKCS8_B64"
  "VAPID_PRIVATE_KEY_PKCS8_B64"
)

usage() {
  cat <<'EOF'
Usage: deploy-edge.sh --domain <PAIR_DOMAIN> --relay-domain <RELAY_DOMAIN> --vapid-subject <MAILTO> [options]

Verifies edge/pair-edge, checks required Cloudflare Worker secrets matching PairEdgeEnv,
and previews or executes deployment via wrangler / cf. Defaults to --dry-run; pass --apply
for live Cloudflare deployment.

Required:
  --domain <PAIR_DOMAIN>             Public Worker hostname (e.g. pair.example.com)
  --relay-domain <RELAY_DOMAIN>      Relay FQDN served in /v1/relays.json (e.g. relay.example.com)
  --vapid-subject <MAILTO>           RFC 8292 VAPID subject (mailto:ops@example.com or https://...)

Options:
  --rat-kid <KID>                    Active rat_v1 signing key ID (default: k2026-12)
  --rat-pubkey-hex <64_HEX>          Ed25519 public key hex matching RAT_SIGNING_PRIVATE_KEY_PKCS8_B64
  --vapid-pubkey-b64url <B64URL>     Uncompressed P-256 public key base64url matching VAPID_PRIVATE_KEY_PKCS8_B64
  --region <REGION>                  Primary relay region ID (default: eu1)
  --quic-port <UDP_PORT>             Relay QUIC Address Discovery UDP port (default: 7842)
  --skip-checks                      Skip pnpm format/typecheck/lint/test preflight
  --dry-run                          Verify and print exact secret + deploy commands (default)
  --apply                            Check live Worker secrets and deploy to Cloudflare
  -h, --help                         Show this help message
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)
      [[ $# -ge 2 ]] || die "--domain requires a value"
      PAIR_DOMAIN="$2"
      shift 2
      ;;
    --relay-domain)
      [[ $# -ge 2 ]] || die "--relay-domain requires a value"
      RELAY_DOMAIN="$2"
      shift 2
      ;;
    --vapid-subject)
      [[ $# -ge 2 ]] || die "--vapid-subject requires a value"
      VAPID_SUBJECT="$2"
      shift 2
      ;;
    --rat-kid)
      [[ $# -ge 2 ]] || die "--rat-kid requires a value"
      RAT_KID="$2"
      shift 2
      ;;
    --rat-pubkey-hex)
      [[ $# -ge 2 ]] || die "--rat-pubkey-hex requires a value"
      RAT_PUBKEY_HEX="$2"
      shift 2
      ;;
    --vapid-pubkey-b64url)
      [[ $# -ge 2 ]] || die "--vapid-pubkey-b64url requires a value"
      VAPID_PUBKEY_B64URL="$2"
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
    --skip-checks)
      SKIP_CHECKS=1
      shift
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

[[ -n "$PAIR_DOMAIN" ]] || die "--domain is required"
[[ -n "$RELAY_DOMAIN" ]] || die "--relay-domain is required"
[[ -n "$VAPID_SUBJECT" ]] || die "--vapid-subject is required"
[[ -d "$EDGE_DIR" ]] || die "edge/pair-edge directory not found: $EDGE_DIR"

FQDN_RE='^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'
[[ "$PAIR_DOMAIN" =~ $FQDN_RE ]] || die "invalid --domain FQDN: $PAIR_DOMAIN"
[[ "$RELAY_DOMAIN" =~ $FQDN_RE ]] || die "invalid --relay-domain FQDN: $RELAY_DOMAIN"
[[ "$VAPID_SUBJECT" == mailto:* || "$VAPID_SUBJECT" == https://* ]] \
  || die "--vapid-subject must start with mailto: or https://"
[[ "$RAT_KID" =~ ^[A-Za-z0-9._-]{1,32}$ ]] || die "invalid --rat-kid: $RAT_KID"
[[ "$RELAY_REGION" =~ ^[A-Za-z0-9_-]{1,16}$ ]] || die "invalid --region: $RELAY_REGION"
if ! [[ "$QUIC_PORT" =~ ^[0-9]+$ ]] || (( QUIC_PORT < 1 || QUIC_PORT > 65535 )); then
  die "invalid --quic-port: $QUIC_PORT"
fi

if [[ -n "$RAT_PUBKEY_HEX" ]] && ! [[ "$RAT_PUBKEY_HEX" =~ ^[0-9a-fA-F]{64}$ ]]; then
  die "--rat-pubkey-hex must be exactly 64 hex characters"
fi
if [[ -n "$VAPID_PUBKEY_B64URL" ]] && ! [[ "$VAPID_PUBKEY_B64URL" =~ ^[A-Za-z0-9_-]{40,128}$ ]]; then
  die "--vapid-pubkey-b64url must be a valid base64url public key string"
fi

if (( SKIP_CHECKS == 0 )); then
  printf '==> Verifying edge/pair-edge (format, typecheck, lint, test)...\n'
  (
    cd "$EDGE_DIR"
    pnpm format:check
    pnpm typecheck
    pnpm lint
    pnpm test
  )
fi

build_relays_json() {
  if command -v jq >/dev/null 2>&1; then
    jq -cn \
      --arg id "$RELAY_REGION" \
      --arg region "$RELAY_REGION" \
      --arg url "https://${RELAY_DOMAIN}/" \
      --argjson quic_port "$QUIC_PORT" \
      '[{id: $id, region: $region, url: $url, quic_port: $quic_port, min_protocol_version: "iroh-relay-v3"}]'
  else
    node -e '
      const [id, region, url, port] = process.argv.slice(1);
      process.stdout.write(JSON.stringify([{
        id,
        region,
        url,
        quic_port: Number(port),
        min_protocol_version: "iroh-relay-v3",
      }]));
    ' "$RELAY_REGION" "$RELAY_REGION" "https://${RELAY_DOMAIN}/" "$QUIC_PORT"
  fi
}

RELAYS_JSON="$(build_relays_json)"
EFFECTIVE_RAT_PUB="${RAT_PUBKEY_HEX:-REPLACE_WITH_64_HEX_ED25519_PUBLIC_KEY}"
EFFECTIVE_VAPID_PUB="${VAPID_PUBKEY_B64URL:-REPLACE_WITH_VAPID_P256_PUBLIC_KEY_B64URL}"

DEPLOY_ARGS=(
  deploy
  --var "RAT_SIGNING_KID:${RAT_KID}"
  --var "RAT_SIGNING_PUBLIC_KEY_HEX:${EFFECTIVE_RAT_PUB}"
  --var "VAPID_SUBJECT:${VAPID_SUBJECT}"
  --var "VAPID_PUBLIC_KEY_B64URL:${EFFECTIVE_VAPID_PUB}"
  --var "RELAYS_JSON:${RELAYS_JSON}"
)

print_cmd() {
  printf '  '
  printf '%q ' "$@"
  printf '\n'
}

if [[ "$MODE" == "dry-run" ]]; then
  cat <<EOF

=== pair-edge Cloudflare Deployment Plan (DRY RUN) ===
Worker Directory:  ${EDGE_DIR}
Edge Domain:       ${PAIR_DOMAIN} (attach via Cloudflare Workers Custom Domain)
Relay Directory:   ${RELAYS_JSON}
VAPID Subject:     ${VAPID_SUBJECT}
Signing Key ID:    ${RAT_KID}

Required Cloudflare Worker secrets (must be provisioned before live traffic):
EOF
  for secret in "${REQUIRED_SECRETS[@]}"; do
    printf '  - %s\n' "$secret"
  done

  printf '\nProvision secrets interactively (stdin, never commit):\n'
  for secret in "${REQUIRED_SECRETS[@]}"; do
    print_cmd pnpm --dir "$EDGE_DIR" exec wrangler secret put "$secret"
  done

  printf '\nDeploy Worker command:\n'
  print_cmd pnpm --dir "$EDGE_DIR" exec wrangler "${DEPLOY_ARGS[@]}"

  cat <<EOF

Attach custom domain in Cloudflare (auto-provisions DNS + TLS):
  Workers & Pages -> pair-edge -> Settings -> Domains & Routes -> Add Custom Domain: ${PAIR_DOMAIN}
  (Or configure "routes": [{"pattern": "${PAIR_DOMAIN}", "custom_domain": true}] in a local deploy override.)

Dry-run complete. Re-run with --apply (plus --rat-pubkey-hex and --vapid-pubkey-b64url) to deploy.
EOF
  exit 0
fi

[[ -n "$RAT_PUBKEY_HEX" ]] || die "--rat-pubkey-hex is required for --apply"
[[ -n "$VAPID_PUBKEY_B64URL" ]] || die "--vapid-pubkey-b64url is required for --apply"

printf '==> Checking provisioned Cloudflare Worker secrets...\n'
SECRET_LIST_JSON="$(cd "$EDGE_DIR" && pnpm exec wrangler secret list --format json)"
has_secret() {
  local name="$1"
  if command -v jq >/dev/null 2>&1; then
    jq -e --arg name "$name" 'any(.[]; .name == $name)' <<<"$SECRET_LIST_JSON" >/dev/null 2>&1
  else
    node -e '
      const target = process.argv[1];
      const list = JSON.parse(process.argv[2]);
      process.exit(Array.isArray(list) && list.some((s) => s && s.name === target) ? 0 : 1);
    ' "$name" "$SECRET_LIST_JSON"
  fi
}

MISSING_SECRETS=()
for secret in "${REQUIRED_SECRETS[@]}"; do
  if ! has_secret "$secret"; then
    MISSING_SECRETS+=("$secret")
  fi
done

if (( ${#MISSING_SECRETS[@]} > 0 )); then
  printf 'error: missing required Cloudflare Worker secrets:\n' >&2
  for secret in "${MISSING_SECRETS[@]}"; do
    printf '  pnpm --dir %q exec wrangler secret put %s\n' "$EDGE_DIR" "$secret" >&2
  done
  exit 1
fi

printf '==> Deploying pair-edge Worker...\n'
if command -v cf >/dev/null 2>&1 && cf --help >/dev/null 2>&1; then
  printf '    (cf CLI detected; deploying Worker bundle with wrangler --var bindings)\n'
fi
(
  cd "$EDGE_DIR"
  pnpm exec wrangler "${DEPLOY_ARGS[@]}"
)

cat <<EOF

Deployed pair-edge Worker.
Verify Custom Domain ${PAIR_DOMAIN} is attached and run:
  curl -fsS https://${PAIR_DOMAIN}/v1/relays.json
EOF
