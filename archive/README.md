# Archived Legacy ARGUS Components

This directory preserves the earlier evolutionary stages of ARGUS (Jan–Nov 2026) with full Git history after the strategic pivot to **`argus-verify`** (the model-agnostic Proof-Carrying AML Investigation & SAR Verification Protocol at the repository root):

- `legacy-forge/`: Original synthetic scale-free transaction graph generator, crime injector, and Protobuf schemas (AgentBeats "Green Agent").
- `legacy-tracer/`: Original LangGraph + OpenAI SAR drafter and NetworkX structuring/layering heuristics ("Purple Agent").
- `legacy-scenarios/`: Original A2A Docker/Rust/Envoy benchmark harnesses and Render deployment manifests.
- `legacy-workbench/`: Earlier self-hosted PostgreSQL 16 + React/FastAPI standalone AML workbench prototype (`argus-app/`). Its strongest primitives—exact `Decimal` canonical intake, double-posting collapse, independent upstream reconciliation, RFC-8785 canonical manifests, contributor-ancestry independence, and offline verification—were extracted, upgraded with Ed25519 signatures, FinCEN SAR XML 2.0 compilation, SAR tipping-off isolation, and LLM claim auditing into `argus_verify/`.
- `legacy-docs/`: Historical PRDs, ADRs, competition scripts, and IDE steering configs.

Nothing in `archive/` is imported by or required for `argus-verify`.
