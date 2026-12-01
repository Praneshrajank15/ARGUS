"""Pytest configuration ensuring deterministic, stall-free Hypothesis runs on read-only & cloud-synced roots."""
from __future__ import annotations

import os

from hypothesis import settings
from hypothesis.database import InMemoryExampleDatabase

if not os.environ.get("HYPOTHESIS_STORAGE_DIRECTORY"):
    settings.register_profile(
        "argus_ephemeral_memory",
        database=InMemoryExampleDatabase(),
    )
    settings.load_profile("argus_ephemeral_memory")
