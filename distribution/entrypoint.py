"""Apply model-specific image defaults without changing source installations."""

import os

from cwe_mcp.cli import app

if __name__ == "__main__":
    # Match Pydantic Settings' case-insensitive environment lookup.
    settings = {name.upper(): value for name, value in os.environ.items()}
    model = settings.get("CWE_MCP_REASONING_MODEL", "gpt-5.4-mini")
    if model == "gpt-5.4-mini":
        for name, value in {
            "CWE_MCP_REASONING_MODEL": model,
            "CWE_MCP_REASONING_PRICING_DATE": "2026-12-26",
            "CWE_MCP_REASONING_INPUT_USD_PER_MILLION": "0.75",
            "CWE_MCP_REASONING_OUTPUT_USD_PER_MILLION": "4.50",
        }.items():
            if name not in settings:
                os.environ[name] = value
    app(prog_name="cwe-mcp")
