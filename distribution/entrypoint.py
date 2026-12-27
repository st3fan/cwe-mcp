"""Apply model-specific image defaults without changing source installations."""

import os

from cwe_mcp.cli import app

if __name__ == "__main__":
    # Compose can unset Dockerfile ENV values when forwarding optional settings.
    defaults = {
        "CWE_MCP_EMBEDDING_PRICING_DATE": "2026-12-26",
        "CWE_MCP_EMBEDDING_USD_PER_MILLION": "0.02",
        "CWE_MCP_EMBEDDING_MAX_USD": "0.001",
        "CWE_MCP_EMBEDDING_MAX_REQUESTS": "1",
        "CWE_MCP_BUILD_MAX_USD": "0.01",
        "CWE_MCP_REASONING_MAX_USD": "0.04",
    }
    # Match Pydantic Settings' case-insensitive environment lookup.
    settings = {
        name.upper(): value
        for name, value in os.environ.items()
        if name.upper().startswith("CWE_MCP_")
    }
    model = settings.get("CWE_MCP_REASONING_MODEL", "gpt-5.4-mini")
    if settings.get("CWE_MCP_PROVIDER", "openai") != "openai":
        defaults = {}
    elif model == "gpt-5.4-mini":
        defaults |= {
            "CWE_MCP_REASONING_MODEL": model,
            "CWE_MCP_REASONING_PRICING_DATE": "2026-12-26",
            "CWE_MCP_REASONING_INPUT_USD_PER_MILLION": "0.75",
            "CWE_MCP_REASONING_OUTPUT_USD_PER_MILLION": "4.50",
        }
    defaults.update(CWE_MCP_BUILD_MAX_REQUESTS="64", CWE_MCP_BUILD_MAX_SECONDS="300")
    for name, value in defaults.items():
        if name not in settings:
            os.environ[name] = value
    app(prog_name="cwe-mcp")
