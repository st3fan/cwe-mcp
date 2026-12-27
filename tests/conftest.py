import os

import pytest


@pytest.fixture(autouse=True)
def isolate_inference(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in tuple(os.environ):
        if name.upper().startswith(("CWE_MCP_", "OMLX_", "OPENAI_")):
            monkeypatch.delenv(name)
