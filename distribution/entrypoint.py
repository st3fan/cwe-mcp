"""Apply model-specific image defaults without changing source installations."""

import os

from cwe_mcp.cli import app

if __name__ == "__main__":
    # Compose can unset Dockerfile ENV values when forwarding optional settings.
    defaults = {
        "CWE_MCP_BUILD_MAX_REQUESTS": "64",
        "CWE_MCP_BUILD_MAX_SECONDS": "300",
    }
    # Match Pydantic Settings' case-insensitive environment lookup.
    settings = {
        name.upper(): value
        for name, value in os.environ.items()
        if name.upper().startswith("CWE_MCP_")
    }
    if settings.get("CWE_MCP_PROVIDER", "openai") == "openai":
        defaults.update(
            CWE_MCP_CLASSIFICATION_MODEL="gpt-5.4-mini",
            CWE_MCP_EMBEDDING_MAX_REQUESTS="1",
        )
    for name, value in defaults.items():
        if name not in settings:
            os.environ[name] = value
    app(prog_name="cwe-mcp")
