from __future__ import annotations

import os
import pytest


@pytest.fixture(autouse=True)
def _isolate_council_ledger_dir(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate pytest ledger writes away from ~/.gemini/council unless explicitly set."""
    if not os.environ.get("COUNCIL_LEDGER_DIR", "").strip():
        monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path_factory.mktemp("council-pytest-ledger")))
