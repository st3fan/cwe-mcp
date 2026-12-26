FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS python

# A named build context can supply the same archive locally. Both paths use
# the pin in the checkout and the application's full collection verifier.
FROM scratch AS cwe-data
ADD https://github.com/st3fan/cwe-mcp/releases/download/data-cwe-5.1-r1/cwe-5.1-r1.tar /cwe-5.1-r1.tar

FROM python AS build
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /opt/cwe-mcp
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-install-project --no-python-downloads --no-build
COPY src/ src/
RUN --network=none uv sync --locked --offline --no-dev --no-editable
COPY distribution/bundle.py distribution/bundle.sha256 ./
COPY --from=cwe-data /cwe-5.1-r1.tar /bundle.tar
RUN --network=none .venv/bin/python bundle.py install /bundle.tar data

FROM python
WORKDIR /opt/cwe-mcp
COPY --from=build /opt/cwe-mcp/.venv .venv/
COPY --from=build /opt/cwe-mcp/data data/
COPY LICENSE distribution/NOTICES.txt distribution/entrypoint.py distribution/healthcheck.py ./
ENV PATH="/opt/cwe-mcp/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    CWE_MCP_CATALOG_DIR=/opt/cwe-mcp/data \
    CWE_MCP_TRANSPORT=http \
    CWE_MCP_HTTP_HOST=0.0.0.0 \
    CWE_MCP_EMBEDDING_PRICING_DATE=2026-12-26 \
    CWE_MCP_EMBEDDING_USD_PER_MILLION=0.02 \
    CWE_MCP_EMBEDDING_MAX_USD=0.001 \
    CWE_MCP_EMBEDDING_MAX_REQUESTS=1 \
    CWE_MCP_REASONING_MAX_USD=0.04
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 CMD ["python", "healthcheck.py"]
ENTRYPOINT ["python", "entrypoint.py"]
CMD ["serve"]
