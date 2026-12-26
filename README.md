![A highlighted path connects a vulnerability report to a weakness in the CWE catalog.](docs/header.webp)

# cwe-mcp

Search MITRE’s CWE catalog and map vulnerability reports to the underlying
weaknesses. This self-hosted MCP server ranks the matches and explains each one.

## Docker Compose

Save this as `compose.yaml` in an empty directory:

```yaml
services:
  cwe-mcp:
    image: ghcr.io/st3fan/cwe-mcp:develop
    ports:
      - "127.0.0.1:8000:8000"
    environment:
      - OPENAI_API_KEY
      - CWE_MCP_BEARER_TOKEN
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

Set `OPENAI_API_KEY` and a separate, long random `CWE_MCP_BEARER_TOKEN` in your
environment, then start the server:

```sh
docker compose up -d --wait
```

Connect your MCP client to `http://127.0.0.1:8000/mcp` over Streamable HTTP using
the bearer token. Classification, semantic search and hybrid search can send
data to OpenAI and [incur charges](ABOUT.md#external-processing-and-cost).

[Usage and configuration](ABOUT.md) · [Development](DEVELOPING.md) · [Image tags and updates](distribution/README.md#image-tags)
