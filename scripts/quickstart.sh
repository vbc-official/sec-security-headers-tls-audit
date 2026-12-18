#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="168"
SKILL_SLUG="sec-security-headers-tls-audit"
REPO_URL="https://github.com/vbc-official/sec-security-headers-tls-audit.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Target Domains & Endpoints" "Public web origins, API domains, and CDN/load-balancer termination points."
  printf '  - %s: %s\n' "Third-Party Integrations" "Required external script, style, font, image, and iframe origins (e.g., Stripe, analytics)."
  printf '  - %s: %s\n' "Proxy / Framework Config" "Nginx, Caddy, Cloudflare Transform Rules, or Next.js/Express middleware."
  printf '  - %s: %s\n' "Client Compatibility" "Minimum supported browser/OS versions."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Hardened TLS 1.2/1.3 load-balancer/proxy configuration."
  printf '%s\n' "2. [ ] Complete HTTP security headers middleware/config (HSTS, nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors)."
  printf '%s\n' "3. [ ] Strict nonce-based CSP (Report-Only -> Enforced rollout plan)."
  printf '%s\n' "4. [ ] Verification output from curl/header inspection and `testssl.sh`."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
