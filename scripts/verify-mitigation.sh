#!/usr/bin/env bash
# ==============================================================================
# Defensive Verification Script: Drupal Fail2Install Mitigation Check
# Purpose: Safely verifies HTTP access denial on /core/install.php variants and
#          (optionally) checks local Drupal state & settings.php permissions.
# Safety:  Read-only defensive verification only. No exploit or flood traffic.
# Usage:   ./verify-mitigation.sh https://your-drupal-site.example [drupal-webroot]
# ==============================================================================

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <base_url> [drupal_webroot]"
  echo "Example: $0 https://example.com /var/www/html/web"
  exit 1
fi

BASE_URL="${1%/}"
WEBROOT="${2:-}"
PASS=0
FAIL=0

check_blocked() {
  local path="$1"
  local label="$2"
  local code

  code=$(curl --noproxy "127.0.0.1,localhost,::1" -sS -o /dev/null -w "%{http_code}" --max-time 10 "${BASE_URL}${path}" || echo "ERR")
  if [[ "$code" == "403" || "$code" == "404" || "$code" == "410" ]]; then
    echo "[PASS] ${label} (${path}) -> HTTP ${code}"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] ${label} (${path}) -> HTTP ${code} (Expected 403/404)"
    FAIL=$((FAIL + 1))
  fi
}

echo "=== 1. Perimeter HTTP Access Checks against ${BASE_URL} ==="
check_blocked "/core/install.php" "Standard installer endpoint"
check_blocked "/core/install.php/bypass" "PATH_INFO bypass variant"
check_blocked "/core/install.php?profile=standard" "Query-string variant"
check_blocked "/CORE/INSTALL.PHP" "Uppercase path variant"
check_blocked "/install.php" "Legacy root installer path"
check_blocked "/sites/default/files/probe.php" "Upload dir PHP execution block"
check_blocked "/sites/default/files/probe.php/bypass" "Upload dir PHP PATH_INFO block"
check_blocked "/sites/default/settings.php" "Direct settings.php access block"

home_code=$(curl --noproxy "127.0.0.1,localhost,::1" -sS -o /dev/null -w "%{http_code}" --max-time 10 "${BASE_URL}/" || echo "ERR")
echo "[INFO] Homepage (${BASE_URL}/) -> HTTP ${home_code}"

if [[ -n "$WEBROOT" ]]; then
  echo ""
  echo "=== 2. Local Filesystem & Drupal State Checks in ${WEBROOT} ==="
  SETTINGS="${WEBROOT}/sites/default/settings.php"
  if [[ -f "$SETTINGS" ]]; then
    perms=$(stat -c "%a %U:%G" "$SETTINGS" 2>/dev/null || stat -f "%Lp %Su:%Sg" "$SETTINGS")
    echo "[INFO] settings.php permissions: ${perms} (recommended: 440 or 444, non-web owner)"
  else
    echo "[WARN] settings.php not found at ${SETTINGS}"
  fi

  if command -v drush >/dev/null 2>&1; then
    echo "[INFO] Drupal version: $(drush --root="${WEBROOT}" status --field=drupal-version 2>/dev/null || echo 'unavailable')"
    task_val=$(drush --root="${WEBROOT}" state:get install_task 2>/dev/null || echo "unavailable")
    token_val=$(drush --root="${WEBROOT}" state:get install_session_token 2>/dev/null || echo "")
    echo "[INFO] install_task state: '${task_val}' (must be 'done')"
    echo "[INFO] install_session_token: '${token_val}' (must be empty)"
    if [[ "$task_val" == *"done"* && -z "$token_val" ]]; then
      echo "[PASS] Drupal installation state is finalized ('done')."
      PASS=$((PASS + 1))
    else
      echo "[FAIL] Drupal installation state may be incomplete! Run 'drush updatedb' after patching."
      FAIL=$((FAIL + 1))
    fi
  else
    echo "[INFO] Drush not found in PATH; skipping state checks."
  fi
fi

echo ""
echo "=== Summary: ${PASS} passed, ${FAIL} failed ==="
if [[ $FAIL -gt 0 ]]; then
  exit 2
fi
