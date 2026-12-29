![A highlighted path connects a vulnerability report to a weakness in the CWE catalog.](docs/header.webp)

# cwe-mcp

Search MITRE’s CWE catalog and map vulnerability reports to the underlying
weaknesses. This self-hosted MCP server ranks the matches and explains each one.

## Docker Compose

Published images target **Linux x86_64 (`linux/amd64`)**. On ARM64 hosts,
including Apple Silicon, enable AMD64 emulation and add `platform: linux/amd64`
under `cwe-mcp` in the example you choose.

Choose **one** provider and save its example as `compose.yaml` in an empty
directory. Set `CWE_MCP_BEARER_TOKEN` in your environment to a long, random
token distinct from your provider key. These examples target `develop` with
startup indexing. For v0.1.0, use the [previous setup](https://github.com/st3fan/cwe-mcp/tree/49b1a61caf9c39bf39ff2b383045abc9acc1cd87#docker-compose)
with the `0.1.0` tag.

Both examples automatically send the public CWE catalog to your provider when
the index is missing; there is no build switch. Keep the volume to
[reuse the index](ABOUT.md#catalog-index-cache). Enabled
[model checks](ABOUT.md#startup-diagnostics) run once per model pair. Already
checked warm restarts are offline; failed or interrupted startup attempts block
further automatic calls until [manual recovery](ABOUT.md#recover-a-failed-build).
Provider charges can apply. Neither provider uses runtime USD settings or caps.

By default, the server [keeps classification results in memory](ABOUT.md#classification-result-cache)
for identical reports. Explanations may repeat sensitive details. To opt out,
add `- CWE_MCP_CLASSIFICATION_CACHE_ENABLED=false` under `environment`.

### OpenAI

Set `OPENAI_API_KEY` in your environment. The first build (47 requests),
classification and semantic or hybrid searches can
[incur charges](ABOUT.md#external-processing-and-cost).

```yaml
services:
  cwe-mcp:
    image: ghcr.io/st3fan/cwe-mcp:develop
    ports:
      - "127.0.0.1:8000:8000"
    environment:
      - OPENAI_API_KEY
      - CWE_MCP_BEARER_TOKEN
      - CWE_MCP_CHECK_MODELS_ON_STARTUP=true
    volumes:
      - cwe-index:/index
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  cwe-index:
```

```sh
docker compose up -d --wait
```

### Local via oMLX

Run your own [oMLX server or gateway](ABOUT.md#run-with-omlx) with
`/v1/embeddings` and `/v1/responses`. Set `OMLX_BASE_URL` (ending in `/v1`)
and `OMLX_API_KEY` in your environment. No OpenAI key is needed.

Use the exact model IDs your server exposes. The example uses direct oMLX IDs.
For a gateway, add its prefix to both IDs, for example `MacStudio/`.

```yaml
services:
  cwe-mcp:
    image: ghcr.io/st3fan/cwe-mcp:develop
    ports:
      - "127.0.0.1:8000:8000"
    environment:
      - CWE_MCP_BEARER_TOKEN
      - CWE_MCP_PROVIDER=omlx
      - OMLX_BASE_URL
      - OMLX_API_KEY
      - CWE_MCP_CLASSIFICATION_MODEL=Qwen3.8-27B-oQ4e-mtp
      - CWE_MCP_EMBEDDING_MODEL=Qwen3-Embedding-0.6B-8bit
      - CWE_MCP_CHECK_MODELS_ON_STARTUP=true
    volumes:
      - cwe-index:/index
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  cwe-index:
```

```sh
docker compose up -d --wait
```

If the embedding weights change, use a new model ID or
[manually reset the index](ABOUT.md#recover-a-failed-build).

### Connect your MCP client

Use Streamable HTTP at `http://127.0.0.1:8000/mcp` with your bearer token.
For an offline check, call `get_cwe` with `{"identifier":"532"}`. It should
return [CWE-532](https://cwe.mitre.org/data/definitions/532.html).

[Usage and configuration](ABOUT.md) · [Development](DEVELOPING.md) · [Image tags and updates](distribution/README.md#image-tags)
