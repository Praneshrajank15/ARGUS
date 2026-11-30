#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="${HARBOR_WORKSPACE_DIR:-/workspace}"
LOG_DIR="${HARBOR_VERIFIER_LOG_DIR:-/logs/verifier}"
SEED="${ARGUS_KERNELGUARD_SEED:-42}"
mkdir -p "${LOG_DIR}"
python3 "${SCRIPT_DIR}/verify.py" --workspace "${WORKSPACE_DIR}" --log-dir "${LOG_DIR}" --seed "${SEED}"
