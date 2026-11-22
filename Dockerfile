# syntax=docker/dockerfile:1
# =============================================================================
# argus-verify v1.1.0 — Stateless FastAPI Verification Sidecar (+ Z3 [smt])
# Hardened non-root production container for Render / Kubernetes / VPC sidecar.
# =============================================================================
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8000

# Runtime shared libraries required by z3-solver (libz3.so -> libgomp1, libstdc++6)
# plus curl for container health probes. All Python deps install from binary wheels.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libgomp1 \
        libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy package metadata and Python packages
COPY pyproject.toml README.md ./
COPY argus_verify ./argus_verify
COPY benchmarks ./benchmarks

# Install argus-verify with FastAPI sidecar + optional Z3 SMT solver
RUN pip install --no-cache-dir --prefer-binary ".[sidecar,smt]"

# Build-time verification gate: confirm Z3 native C++ solver executes cleanly
# and the FastAPI sidecar ASGI factory initializes without missing libs.
RUN python -c "import z3; s = z3.Solver(); x = z3.Int('x'); s.add(x > 0, x < 2); assert s.check() == z3.sat; from argus_verify.server import create_sidecar_app; app = create_sidecar_app(); print(f'ARGUS_SIDECAR_READY version={app.version} z3={z3.get_version_string()}')"

# Drop privileges to an unprivileged non-root runtime user
RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD sh -c 'curl -fsS "http://127.0.0.1:${PORT:-8000}/health" > /dev/null || exit 1'

# Single Uvicorn worker keeps RSS well inside Render Free Tier's 512 MB RAM budget
# while binding dynamically to Render's injected $PORT.
CMD ["sh", "-c", "exec python -m uvicorn --factory argus_verify.server:create_sidecar_app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
