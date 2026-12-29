# Using cwe-mcp

`cwe-mcp` helps security engineers and automated review tools classify
reported vulnerabilities using MITRE's Common Weakness Enumeration (CWE).

The [CLI](DEVELOPING.md#install-from-source) can build and search a local copy of CWE 5.1,
classify reports with OpenAI or [oMLX](#run-with-omlx) and compare direct and catalog-grounded predictions
on reviewed cases. MCP clients can look up entries, search the catalog and
classify reports over stdio or authenticated Streamable HTTP.

## Run with Docker

The published Linux x86_64 (`linux/amd64`) image includes CWE 5.1 and a
keyword index. On ARM64 hosts, use AMD64 emulation with `docker run --platform
linux/amd64` or [configure Compose](README.md#docker-compose).

**`serve` automatically builds missing catalog embeddings, with no switch.**
This sends public catalog text to your provider and can incur charges. Keep the
[cache volume](#catalog-index-cache) across upgrades. For v0.1.0, see
[migration and rollback](distribution/README.md#updates-and-rollback).

The repository's [compose.yaml](compose.yaml) defaults to `latest`. Until the
next release, select a `develop` image containing startup indexing, as in the
[standalone Compose examples](README.md#docker-compose):

```sh
export CWE_MCP_IMAGE=ghcr.io/st3fan/cwe-mcp:develop
```

Alternatively, build from the repository root:

```sh
export CWE_MCP_IMAGE=cwe-mcp:local
docker build -t "$CWE_MCP_IMAGE" .
```

Supply `OPENAI_API_KEY` and a distinct, long random `CWE_MCP_BEARER_TOKEN`
in the runtime environment through your secret manager. Do not pass values on
the command line. Choose **one** launch method:

```sh
docker run --rm --read-only -p 127.0.0.1:8000:8000 \
  -v cwe-index:/index \
  -e OPENAI_API_KEY -e CWE_MCP_BEARER_TOKEN "$CWE_MCP_IMAGE"
```

Or run the single service in [compose.yaml](compose.yaml) with Docker Compose:

```sh
docker compose up -d --wait
docker compose ps
# To stop and remove it:
docker compose down
```

Connect a [Streamable HTTP](#streamable-http) client to `http://127.0.0.1:8000/mcp`
with the bearer token. Call `get_cwe` with `{"identifier":"532"}` for an offline
check. The response should link to [CWE-532](https://cwe.mitre.org/data/definitions/532.html).
Readiness checks `GET /healthz` with the token inside the container. Neither
readiness nor lookup spends money. MCP always requires a bearer token over HTTP.
The [optional web page](#optional-web-page) is off by default.

**Privacy and access.** Docker administrators can inspect container environments.
Avoid sharing `docker inspect` or rendered `docker compose config` output. Compose
can read `.env` implicitly; use a trusted directory. Recreate the container to
rotate credentials. For remote use, terminate HTTPS at a trusted reverse proxy,
preserve Host, Origin and Authorization, and disable request body, query and
header logging. Keep the probe's loopback Host alongside the public authority:

```sh
export CWE_MCP_HTTP_ALLOWED_HOSTS='["cwe.example.org","127.0.0.1:8000"]'
```

For the README Compose examples, add this line to the service's existing
`environment` list instead:

```yaml
- 'CWE_MCP_HTTP_ALLOWED_HOSTS=["cwe.example.org","127.0.0.1:8000"]'
```

In a deployment dashboard, enter only `["cwe.example.org","127.0.0.1:8000"]`
as the value, without surrounding single quotes. Host entries have no scheme
or path. The web form already requires a matching origin. You don't need to
set `CWE_MCP_HTTP_ALLOWED_ORIGINS` to enable it.

Include a nonstandard external port in the public authority if clients send it.
Set `CWE_MCP_HTTP_ALLOWED_ORIGINS` only for trusted, exact origins. Compose
forwards only the variables listed under `environment`. Add any overrides to
that list or use the repository's [compose.yaml](compose.yaml). With `docker run`,
add `-e NAME` for each override.

If `serve` rejects an HTTP, web or tool limit setting, it names the first
invalid variable and gives the expected format without printing its value.
Omit optional limits to use their defaults. An empty string such as
`CWE_MCP_WEB_CONCURRENCY=` is not a valid integer.

## Startup diagnostics

Run `docker compose logs cwe-mcp` to see the build, active transport, web
settings, provider, model IDs, limits and verified index. Published images
include the Git revision and, for a stable release, its version. The package
version alone may be `0.0.0` on development builds. `serve` writes these
messages to stderr, keeping stdout available for MCP. Use non-sensitive model
names: operators with log access can see them, including gateway prefixes.

**`CWE_MCP_CHECK_MODELS_ON_STARTUP=true` checks both models once per model
pair**, even if the index was prebuilt. The README examples enable it.
The app and repository Compose files default to `false`. To enable it in an
existing deployment, pass the variable to the container and recreate it.
Changing the classification model leaves the index intact. With checks enabled,
`serve` tests the new pair unless it has already passed.
Provider charges and cold model load times apply. A successful
check is persisted in the cache: unchanged warm restarts work offline and do
not test current provider availability.

After local validation, `serve` locks the cache and records an attempt before
the first automatic API call, including probes. Failed or interrupted attempts
block subsequent starts **before either API is called**. Completed work is
reused; restarting never turns a failed check into a successful one. A missing
index on read-only storage, or an inability to persist a new attempt, also fails
before calls. See [manual recovery](#recover-a-failed-build).

`serve` checks a fixed embedding query against the configured dimensions.
On oMLX it compares a public reference row with the cached index or the first
batch of a new build. The classification check sends a synthetic report with no
candidates to the Responses API and validates the structured reply.
The checks test compatibility, not classification
accuracy. They use the normal request and time limits, without retries,
and share `CWE_MCP_CLASSIFICATION_MAX_SECONDS` (default 60 seconds).

```text
INFO Embedding check: OK (183 ms)
ERROR Classification check: HTTP 404 (92 ms)
ERROR Startup failed: model checks did not pass
```

Check the failing model ID, gateway prefix and API route for a 404. For a
timeout, compare the model load time with the logged timeout and deadline.
When checks are enabled, both must pass before serving, including local lookups.
If the first check exhausts the deadline, the log marks the second as skipped.
Disable probes when prebuilding for read-only startup unless that model pair
has already passed checks in the same cache. Health checks never repeat them.

## Catalog index cache

On a cache miss, `serve` automatically builds for the configured provider,
over HTTP or stdio, including source installs. There is no startup build
switch. It verifies the catalog and configuration, applies the restart guard,
locks the destination and stages the build (as UID 10001 in the image). Only a
complete, verified index becomes visible. Use trusted local storage with file locking
and atomic rename. The root filesystem stays read-only. Never share this
volume with untrusted writers or a simulated provider.

The image sets `CWE_MCP_INDEX_CACHE_DIR=/index`. Each catalog digest, index
format, preprocessing and library version, provider, embedding model
and dimension combination gets its own directory. A changed profile can cost
another build. Switching back reuses the old index. Changing only the classification
model or rotating credentials does not trigger a build. `docker compose down`
keeps the volume. Docker run and Compose create different
volume names unless you explicitly select the same one.

With the repository Compose files, preview without inference or index writes:

```sh
docker compose run --rm cwe-mcp index build --version 5.1 --mode hybrid
```

CWE 5.1 has 1,479 public rows. OpenAI takes 47 batches; the oMLX example takes 48.
The image sets `CWE_MCP_BUILD_MAX_REQUESTS=64` and `CWE_MCP_BUILD_MAX_SECONDS=300`
independently of query limits. There are no runtime dollar limits on either
provider. Startup never retries provider requests.
Allow time for the first build before connecting. Docker gives startup seven
minutes; extend the health check start period for longer builds or model checks.

For strictly offline startup or a short stdio timeout, **build explicitly**
with permission to contact the provider, then mount the cache read-only:

```sh
CWE_MCP_INDEX_ACCESS=rw docker compose run --rm cwe-mcp \
  index build --version 5.1 --mode hybrid --live
export CWE_MCP_INDEX_ACCESS=ro
export CWE_MCP_CHECK_MODELS_ON_STARTUP=false
docker compose up -d --wait
```

In the standalone examples set the model-check flag to `false` and add `:ro`
to the mount after the build. A missing index on a read-only mount stops startup
before calling either API.

### Recover a failed build

Check `docker compose logs cwe-mcp` for the actual failure and last known stage,
or the terminal output for a manual build. A failed or interrupted automatic
attempt blocks both probes and building on restart, including with legacy
blocked records for the selected cache key. No timed retry clears the block.

Both startup and manual builds log the document and batch counts, batch times,
verification and publication to stderr. The volume records the last stage
before it starts and a safe failure category when available. For example,
`HTTP 503 during embedding batch 3/48` identifies a failed request. If a
process stops without recording a result, `Last stage: embedding batch 3/48`
only tells you where it stopped. Check the container exit status and host logs
for the reason. Concurrent requests share a batch range. Older records may
have no progress details. No provider messages or input text are stored.

Fix the cause before retrying. For an unrecoverable cache, stop the service with
`docker compose down`, identify and remove **only its dedicated index volume**
with `docker volume rm <actual-index-volume-name>`, then start again. Compose
usually prefixes the name with the project name; confirm it before removal.
This loses every cached index and saved check in that volume. The next start
calls the provider again and can incur charges. Never use `docker compose down -v`
as a recovery shortcut: it removes other Compose volumes too. Preserve any volume
needed for rollback; choosing a fresh dedicated volume is an alternative.

The explicit `index build --version 5.1 --mode hybrid --live` remains available
for intentional manual builds. Failed or interrupted provider calls may also
incur charges. No health check, query or report triggers a build or enters the
persistent cache.

## Run with oMLX

Use your own [oMLX](https://github.com/jundot/omlx) server or
[oMLX Gateway v0.6.0 or newer](https://github.com/st3fan/omlx-gateway/releases/tag/v0.6.0) with both `/v1/embeddings`
and `/v1/responses`. No OpenAI account, key or price settings are needed. The
server must support float text embeddings and strict JSON schema output. Use a
trusted endpoint: it receives reports and catalog text. Check its logging and
retention settings. CWE-MCP sends `store: false`, disables thinking and uses
temperature zero for local classification. It checks results locally and never
retries against a different provider or model.

Supply `OMLX_BASE_URL`, `OMLX_API_KEY` (raw key) and a separate
`CWE_MCP_BEARER_TOKEN` through your secret manager. Use an HTTPS origin plus
`/v1`, without credentials, query or fragment. HTTP is allowed only on
`localhost`, `127.0.0.1`, `[::1]` or `host.docker.internal`. On Docker Desktop
for Mac use the last name for a server on the host, not container loopback.
Use HTTPS across the LAN. Do not set `OPENAI_CUSTOM_HEADERS`.

Use exact model IDs, including any gateway prefix. Get the embedding ID from
the gateway's private startup summary, not `/v1/models`. For direct oMLX use
the unprefixed served IDs. Here is an example:

```sh
export CWE_MCP_PROVIDER=omlx
export CWE_MCP_CLASSIFICATION_MODEL=MacStudio/Qwen3.8-27B-oQ4e-mtp
export CWE_MCP_EMBEDDING_MODEL=MacStudio/Qwen3-Embedding-0.6B-8bit
```

The [standalone oMLX example](README.md#local-via-omlx) needs only its own
`compose.yaml`. If you're using the repository instead, [select or build an image](#run-with-docker)
and use both Compose files for every command from the repository root. The
override selects oMLX and clears the OpenAI key. The same [cache policy](#catalog-index-cache)
applies to both providers. The first start sends the public catalog to oMLX:

```sh
export COMPOSE_FILE=compose.yaml:compose.omlx.yaml
docker compose up -d --wait
```

For a source install, set the same provider variables, choose a fresh absolute
`CWE_MCP_INDEX_DIR` and run the same `cwe-mcp index build` commands against the
installed catalog. Keep those variables for `catalog search`, `classify` and
`serve`. The evaluation collectors remain OpenAI-only.

The reference profile expects 1,024 native dimensions and at least 8,192
tokens of embedding context. Set `CWE_MCP_EMBEDDING_DIMENSIONS` (1–4,096) and
`CWE_MCP_EMBEDDING_MAX_INPUT_TOKENS` to match your server. Never set the latter
above its effective limit. CWE-MCP sends `"truncation": false` for both catalog
and query embeddings to ask oMLX to keep the full text. It never retries without
the flag. Some model processors can still clip text, so the client also checks
the configured limit using one token per UTF-8 byte plus 16 for framing,
including the Qwen query instruction when present.

The 1,479 rows take 48 requests with the reference profile. Each subsequent
batch and query includes the first public row to check for a changed vector
space. This check cannot identify every model change. If weights, tokenizer,
quantization or pooling change behind the same ID, use a new model ID or
[manually reset the index](#recover-a-failed-build). The removed embedding
revision setting is ignored. For a different embedding profile, change the
settings and recreate the container.

### Classification result cache

By default, `serve` keeps the 128 most recently used classifications per
interface in memory. Each process has separate caches for MCP and the optional
web page. An exact match on description and optional context returns the full
result without calling the provider. This includes `abstained` and `no_candidates`.
Failures and cancellations are never cached. Simultaneous requests can both
miss and incur charges. MCP still requires `live: true`, and repeated web
submissions still count against the anonymous limits.

The server uses a SHA-256 digest of the structured report as the key.
**Explanations can repeat sensitive details.** Visitors who submit identical
reports can receive the same result and may infer a previous submission from
response time. Nothing enters the persistent catalog index. Entries last until
eviction or restart. The server loads its verified catalog at startup, so
restart to adopt a changed catalog and start with empty caches.

Set `CWE_MCP_CLASSIFICATION_CACHE_ENABLED=false` and restart the server or
recreate the container to disable reuse, including for independent benchmark
runs over MCP. The one-shot CLI and evaluation commands never use this cache.

### Optional web page

**Anyone who can reach the page can use your inference server or spend your OpenAI budget.** The page and
submission handler are both disabled by default. To try them locally with the
repository's Compose file, keep the two credentials and image selected above:

```sh
export CWE_MCP_WEB_ENABLED=true
docker compose up -d --wait
```

Open `http://127.0.0.1:8000/` in a browser with JavaScript. For the short
README examples, add `- CWE_MCP_WEB_ENABLED` under `environment` first. With
`docker run`, include `-e CWE_MCP_WEB_ENABLED`. Set the variable to `false`
and recreate the container to disable the page. Nothing changes for stdio,
`/mcp` or `/healthz`. The HTTP server still requires a bearer token at startup.

**Use example** fills the field locally. **Classify vulnerability** authorizes
processing by the named provider. Leave out confidential details. Unless it can
[reuse a result](#classification-result-cache), the server sends normalized
report text for embedding when needed, then the report and selected
CWE evidence for classification. The page accepts a description up to 4,096 UTF-8
bytes in a form body up to 16 KiB. It keeps the report on screen for editing,
without browser storage, history entries or automatic resubmission.
Review the primary match, alternatives and independent weaknesses against the
linked MITRE entries. A request for more detail or an empty search is distinct
from a service error.

| Environment variable | Default | Scope per process |
| --- | ---: | --- |
| `CWE_MCP_WEB_ENABLED` | `false` | Anonymous GET and POST at `/` only |
| `CWE_MCP_WEB_MAX_PER_10_MINUTES` | 5 | Attempts in the last 10 minutes |
| `CWE_MCP_WEB_MAX_PER_DAY` | 50 | Attempts in the last 24 hours |
| `CWE_MCP_WEB_CONCURRENCY` | 1 | Simultaneous anonymous classifications |

All visitors share both rolling limits (each 1–100,000). The server keeps
timestamps in memory without tracking IP addresses. An admitted attempt counts
even if it fails or the browser disconnects. An exhausted quota returns HTTP
429 with `Retry-After` in seconds. The server rejects excess concurrent work
without queuing. The web limit (1–16) also respects `CWE_MCP_CLASSIFICATION_CONCURRENCY`,
shared with paid MCP requests. One anonymous visitor can consume the quota or
temporarily occupy the last paid slot. Local lookups remain available.

These request quotas are not a billing cap. Restarts reset
the counters, replicas multiply them, and authenticated calls have separate usage.
Check prices, monitor spend and set provider limits where available. Before
remote use, restrict direct backend access and apply TLS, request limits and
logging protections at the proxy. Preserve the public Host and Origin. Form
posts require a matching HTTPS origin (HTTP also works on loopback); adding
an MCP origin does not grant cross-origin form access.

#### Troubleshoot a 502 on submission

Run `docker compose logs cwe-mcp` and look for a line like
`Web classification failed: retrieval_failure.` The browser shows a generic
error. The server writes only the category to stderr, without the report,
provider response or credentials.

| Category | What to check |
| --- | --- |
| `retrieval_failure` | Embedding service and hybrid search |
| `provider_failure` | Classification service and access to the selected model |
| `invalid_output` | Whether the model returned a valid, supported mapping |
| `limit_reached` | Request, time and token limits |
| `configuration_error` | Embedding and classification settings |
| `unknown` | The classifier returned an unrecognized error code |

These categories narrow down the failure. A missing line alone does not prove
that a proxy returned the 502. To bypass the browser and proxy, you can run
this separate check inside the container. **It sends a synthetic report to
the configured provider and may incur charges.**

```sh
docker compose exec -T cwe-mcp python entrypoint.py classify --live <<'EOF'
{"description":"The audit log records plaintext passwords."}
EOF
```

### External processing and cost

Keyword queries stay local. Semantic and hybrid
search can send queries to the selected provider. MCP [classification](#classify-a-report) requires
`live: true` and can send report text, context and catalog evidence for embedding
and classification. Only submit authorized data. OpenAI defaults to
`text-embedding-3-small` (1,536 dimensions) and `gpt-5.4-mini`.
The image allows one attempt per query stage and one concurrent classification
by default.

Neither provider uses runtime prices, pricing dates or USD ceilings for startup,
index builds, search or classification. Old USD settings no longer cap use.
Check [OpenAI prices](https://developers.openai.com/api/docs/pricing/), monitor
usage and set monetary limits at the provider where available. Technical
request, time, token, concurrency and anonymous rate limits still apply;
they are not spending caps. Evaluation-only pricing controls remain separate.

### Local stdio and CLI

For a local stdio client, use the following command without a TTY or published
port. Disable Docker logging so it does not retain protocol output. The attached
client can still record messages. Reuse the volume from `docker run` above or
prebuild it with `docker run --rm --read-only -v cwe-index:/index -e OPENAI_API_KEY "$CWE_MCP_IMAGE" index build --version 5.1 --mode hybrid --live` (charges apply).

```sh
docker run --rm -i --read-only --log-driver=none --no-healthcheck \
  -v cwe-index:/index:ro -e OPENAI_API_KEY -e CWE_MCP_TRANSPORT=stdio "$CWE_MCP_IMAGE"
```

Other CLI commands remain available, for example `docker run --rm "$CWE_MCP_IMAGE" catalog get 532`.
See [builds, updates, rollback and data refresh](distribution/README.md).

## Run the MCP server

For a [source installation](DEVELOPING.md#install-from-source) in OpenAI mode, both transports
require the catalog, a writable [index cache](#catalog-index-cache) on a miss,
`OPENAI_API_KEY`, [embedding settings](DEVELOPING.md#preview-a-hybrid-index) and
[classification settings](#classify-a-report). Startup verifies an existing index
offline unless the selected pair still needs enabled [model checks](#startup-diagnostics).
The offline catalog CLI needs no API key.

Configure a local MCP client to launch the installed
`cwe-mcp` executable with the argument `serve`. Use the absolute path to
`.venv/bin/cwe-mcp` for a source installation. Pass environment variables
through the client, including `CWE_MCP_CATALOG_DIR` if using a custom location.
The process runs as the launching user. `CWE_MCP_TRANSPORT` defaults to `stdio`.
It listens on no port and reserves stdout for protocol messages. Each UTF-8
message must fit in 64 KiB including the newline. Oversize input closes stdio.

### MCP tools

Call `get_cwe` with `{"identifier":"CWE-79"}` to return the same structured
record as `catalog get`. The server verifies the catalog once at startup and
never downloads data or sends lookups to a provider. Restart to load changes.

Call `search_cwe` with `{"query":"Zip Slip","limit":5}` for local keyword
search. `limit` defaults to 10 (1–50). Explicit `mode` values `semantic` and
`hybrid` allow the selected provider to embed the normalized query when needed.
Queries must fit in 4,096 UTF-8 bytes. Check each hit's mapping eligibility.

Call `classify_vulnerability` only with permission to send the report and
catalog evidence to the provider named in the tool description. For example:

```json
{"description":"The audit log records plaintext passwords.","context":"The login handler logs every submitted field.","live":true}
```

`live` must be the boolean `true` on every call. Require confirmation in your
client before sharing data. Omit `context` if unknown. The combined report
including the joining newline must fit in 4,096 UTF-8 bytes. The structured
result matches [the CLI](#classify-a-report): `answered` returns a primary CWE
and up to four ranked alternatives or coexisting weaknesses. `abstained` and
`no_candidates` are successful outcomes. Tool errors such as `invalid_output`
return no recommendation. Treat generated and catalog text as untrusted data.

`CWE_MCP_TOOL_CONCURRENCY` limits simultaneous tool calls (default 8, maximum
128). Calls requiring inference also share `CWE_MCP_CLASSIFICATION_CONCURRENCY`
(default 1, maximum 16). Excess calls return `busy` without queuing. These
limits apply per process; there is no application spending cap.
Client cancellation can interrupt pending work. A retry may incur new charges
even if the client never received the original answer.

### Streamable HTTP

Set `CWE_MCP_TRANSPORT=http` and supply `CWE_MCP_BEARER_TOKEN` through the
environment before starting `cwe-mcp serve`. Generate a long random token
distinct from either inference key. Configure the client for Streamable HTTP at
`/mcp` with `Authorization: Bearer <token>` on **every request**, including
discovery and initialization. No OAuth, cookies or query tokens. Never put
secrets in command arguments. Restart the server to rotate the token.

`CWE_MCP_HTTP_HOST` defaults to `127.0.0.1` and `CWE_MCP_HTTP_PORT` to `8000`.
The stateless endpoint limits each message body to 64 KiB. Set
`CWE_MCP_HTTP_ALLOWED_HOSTS` to a JSON array of Host values, for example
`["cwe.example.org","127.0.0.1"]`. Defaults are loopback names and addresses.
A host without a port also permits the listening port. Clients normally omit
Origin. To trust specific origins set `CWE_MCP_HTTP_ALLOWED_ORIGINS`, for
example `["https://client.example.org"]`. The default is `[]`. There is no
cross-origin browser API.

For remote access, terminate HTTPS at a reverse proxy, preserve Authorization,
Host and Origin, and prevent direct connections to the backend. Disable proxy
logging of headers, query strings and bodies. Use authenticated `GET /healthz`
for readiness: HTTP 200 with `ready` means local startup checks passed. It
never contacts OpenAI or verifies provider availability. An unavailable
listener indicates the service is not ready.

## Classify a report

**`classify --live` sends data to the selected provider.** For [oMLX](#run-with-omlx), use the local settings above. For paid OpenAI calls, supply a verified
hybrid index, `OPENAI_API_KEY` and the [embedding settings](DEVELOPING.md#preview-a-hybrid-index).
Set the classification model and technical limits separately:

```sh
export CWE_MCP_CLASSIFICATION_MODEL=gpt-5.4-mini
uv run cwe-mcp classify --live <<'EOF'
{"description":"The audit log records plaintext passwords.","context":"The login handler logs every submitted field."}
EOF
```

Read one UTF-8 JSON object from stdin, at most 32 KiB including JSON syntax.
`description` is required. `context` is optional. Both must be nonblank strings
when supplied, at most 4,096 UTF-8 bytes together including the joining newline.
Do not submit confidential information. The application does not save reports
or history. The shell and anything capturing stdout may retain sensitive text.

For hybrid search the normalized combined text goes to the embeddings endpoint
when a query vector is needed. The Responses request includes the original
fields, up to ten eligible or review-required candidates, their descriptions,
mapping guidance and relationships within the pool. No examples are appended.
The model gets no tools, history or fallback provider. Requests set `store=false`;
OpenAI's data policies still apply. The application disables agent instrumentation.

On success stdout contains JSON with `catalog_version` and `outcome`:

- `answered`: `ranked` starts with the primary, followed by up to four alternatives
  or independent `coexisting` weaknesses. Each has a numeric `id`, catalog `name`
  and `url`, `role`, explanation and, where required, a review justification.
- `abstained`: `missing_evidence` explains what facts are needed.
- `no_candidates`: retrieval found no permitted candidates, so the classifier
  skipped the model call.

Any invalid recommendation rejects the entire answer. Eligibility and membership
checks cannot verify the truth of an explanation. Treat output as untrusted text.
Invalid input, missing consent, artifact problems, `configuration_error`,
`retrieval_failure`, `provider_failure`, `invalid_output`, `limit_reached` or `busy`
produce a nonzero exit and a diagnostic on stderr instead of a classification.

Optional `CWE_MCP_CLASSIFICATION_` settings: `MAX_REQUESTS` (1), `RETRIES` for transient
errors (0, maximum 2), `TIMEOUT_SECONDS` per classification attempt (30), `MAX_SECONDS`
across both stages (60), `CONCURRENCY` per shared classifier (1, maximum 16),
`MAX_INPUT_TOKENS` (32,768) and `MAX_OUTPUT_TOKENS` (2,048). Raise the
request limit if enabling retries. The serialized request plus 256
bytes of framing must fit the input allowance at one token per byte. Excess
input fails without truncation. Limits apply per invocation; cancellation
cannot guarantee that the provider stops work or billing.

## License

The project code uses the [Apache License 2.0](LICENSE). Third-party software
retains its own licenses. MITRE's [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html)
apply separately to CWE content. The Python package includes the
[MITRE notice](src/cwe_mcp/CWE-TERMS.txt), not the catalog itself.
