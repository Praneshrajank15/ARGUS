"""Authoritative version and wire-protocol constants (`argus_verify/_version.py`).

Stratum S0 leaf module with zero internal package imports, eliminating upward
`cli -> __init__` dependencies while keeping `argus_verify.__version__` authoritative.
"""
from __future__ import annotations

__version__: str = "1.1.0"
BUNDLE_SPEC_VERSION: str = "argus-pc-sar-v1.1"
