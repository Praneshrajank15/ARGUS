# AGENTS.md — `argus-verify` Local Hardware & CI/CD Offload Rule

## Local Machine Policy (14 GB RAM / NVIDIA RTX 3050 Laptop)
This repository is developed on a **14 GB RAM / NVIDIA RTX 3050** gaming laptop. **Do NOT run heavy CI/CD or resource-intensive workloads locally.** All heavy verification and release jobs MUST run in **GitHub Actions** (`.github/workflows/test.yml`, `.github/workflows/release-and-deploy.yml`).

### Prohibited Locally (Run in GitHub Actions Only)
- Full `pytest tests/` runs and full-repo `--cov=argus_verify` coverage runs.
- Full `scripts/mutation_gate.py` sweeps (or `--workers > 2`).
- Local Docker / OCI builds, Harbor container runs, headless Playwright suites, or full `FinBench` / `AMLworld` benchmark sweeps.
- Full release wheel/provenance/deployment CI/CD pipelines.

### Allowed Locally (Fast Targeted Checks Only)
- Targeted lint & strict typing on modified files: `ruff check <changed_files>` and `mypy --strict <changed_files>`.
- Targeted unit tests for edited behavior only (no `--cov`): `pytest tests/<file>.py::<test> -q`.
- Fast static guards: `python -B scripts/pre_commit_guard.py --files <changed> --skip-tools`, `python -B scripts/generate_sbom.py --check`, `python -B scripts/verify_deployment.py --audit-iac`.
- Optional 1–3 targeted mutant checks (`python -B scripts/mutation_gate.py --workers 1 --only MXX`) only when editing a specific mutant invariant.

See `CLAUDE.md` for full architectural invariants (4-dep core purity, zero-LLM verification, strict `LF`).
