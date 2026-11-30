#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="${HARBOR_WORKSPACE_DIR:-/workspace}"
python3 "${SCRIPT_DIR}/solve_oracle.py" --workspace "${WORKSPACE_DIR}"
