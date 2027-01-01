#!/usr/bin/env bash
# Boot script for Vault AI Engine (used by Hugging Face Spaces and Docker).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY="${SCRIPT_DIR}/vault_ai_engine"

if [[ ! -x "${BINARY}" ]]; then
    echo "[vault_ai_engine] ERROR: binary not found or not executable: ${BINARY}" >&2
    exit 1
fi

# Precedence: VAULT_PORT > PORT (injected by the platform) > 8000.
export VAULT_HOST="${VAULT_HOST:-0.0.0.0}"
export VAULT_PORT="${VAULT_PORT:-${PORT:-8000}}"

# Serve static assets (./public) regardless of the launching directory.
cd "${SCRIPT_DIR}"

echo "[vault_ai_engine] starting on ${VAULT_HOST}:${VAULT_PORT}"
exec "${BINARY}"
