#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." >/dev/null 2>&1 && pwd)"

echo "Checking installer shell syntax..."
bash -n "${ROOT_DIR}/scripts/setup-pmg.sh"

echo "Running Perl unit tests..."
perl "${ROOT_DIR}/tests/pmg_ai_filter_unit.t"

if command -v spamassassin >/dev/null 2>&1; then
  echo "SpamAssassin found. To lint installed PMG config, run:"
  echo "  sudo spamassassin --lint"
else
  echo "SpamAssassin not found; skipping PMG lint in this environment."
fi

echo "Smoke tests complete."
