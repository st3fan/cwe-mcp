![A highlighted path connects a vulnerability report to a weakness in the CWE catalog.](docs/header.webp)

# cwe-mcp

Search MITRE’s CWE catalog and map vulnerability reports to the underlying
weaknesses. This self-hosted MCP server ranks the matches and explains each one.

## Docker Compose

Choose **one** provider and save its example as `compose.yaml` in an empty
directory. Set `CWE_MCP_BEARER_TOKEN` in your environment to a long, random
token distinct from your provider key.

### OpenAI

Set `OPENAI_API_KEY` in your environment. The image includes the search index.
Classification, semantic search and hybrid search can send data to OpenAI and
[incur charges](ABOUT.md#external-processing-and-cost).

```yaml
services:
  cwe-mcp:
    image: ghcr.io/st3fan/cwe-mcp:latest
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
    image: ghcr.io/st3fan/cwe-mcp:latest
    ports:
      - "127.0.0.1:8000:8000"
    environment:
      - CWE_MCP_BEARER_TOKEN
      - CWE_MCP_PROVIDER=omlx
      - OMLX_BASE_URL
      - OMLX_API_KEY
      - CWE_MCP_REASONING_MODEL=Qwen3.8-27B-oQ4e-mtp
      - CWE_MCP_EMBEDDING_MODEL=Qwen3-Embedding-0.6B-8bit
      - CWE_MCP_EMBEDDING_REVISION=qwen3-06b-8bit-r1
      - CWE_MCP_INDEX_DIR=/index/5.1
    volumes:
      - omlx-index:/index:${CWE_MCP_INDEX_ACCESS:-ro}
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  omlx-index:
```

Preview the one-time index build without calling oMLX:

```sh
docker compose run --rm cwe-mcp index build --version 5.1 --mode hybrid
```

The build sends the public CWE catalog to oMLX. Only the build needs write
access. The server reuses the index read-only on subsequent starts.

```sh
CWE_MCP_INDEX_ACCESS=rw docker compose run --rm cwe-mcp \
  index build --version 5.1 --mode hybrid --live
docker compose up -d --wait
```

If you change the embedding model, update the revision and
[build a fresh index](ABOUT.md#run-with-omlx).

### Connect your MCP client

Use Streamable HTTP at `http://127.0.0.1:8000/mcp` with your bearer token.
For an offline check, call `get_cwe` with `{"identifier":"532"}`. It should
return [CWE-532](https://cwe.mitre.org/data/definitions/532.html).

[Usage and configuration](ABOUT.md) · [Development](DEVELOPING.md) · [Image tags and updates](distribution/README.md#image-tags)
