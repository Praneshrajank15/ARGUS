# Stage 1: Materialize zero-label /workspace artifacts at build time
FROM python:3.12-slim AS workspace_builder
ARG ARGUS_KERNELGUARD_SEED=42
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /build
COPY . /build/repo
RUN pip install --no-cache-dir --no-index /build/repo || pip install --no-cache-dir /build/repo
RUN python3 /build/repo/benchmarks/harbor/tasks/defensive_sar_decoy_coffee_and_rent/environment/bootstrap_workspace.py --workspace /out_workspace --seed "${ARGUS_KERNELGUARD_SEED}"

# Stage 2: Air-gapped non-root agent runtime (ZERO benchmarks/, ZERO tests/, ZERO seed env)
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /tmp/argus_pkg
COPY pyproject.toml README.md LICENSE ./
COPY argus_verify ./argus_verify
RUN pip install --no-cache-dir --no-index . || pip install --no-cache-dir . \
    && rm -rf /tmp/argus_pkg
RUN useradd -m -u 1000 agent \
    && mkdir -p /workspace
COPY --from=workspace_builder --chown=agent:agent /out_workspace /workspace
USER agent
WORKDIR /workspace
