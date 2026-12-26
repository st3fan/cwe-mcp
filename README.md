# cwe-mcp

`cwe-mcp` aims to help security engineers and automated review tools classify
reported vulnerabilities using MITRE's Common Weakness Enumeration (CWE).

**Current status:** the CLI can build and search a local copy of CWE 5.1,
classify reports with OpenAI and compare direct and catalog-grounded predictions
on reviewed cases. MCP clients can look up entries, search the catalog and
classify reports over stdio or authenticated Streamable HTTP.

## Run with Docker

The Linux AMD64 and ARM64 image includes CWE 5.1 and both search indexes.
No volume, application config file, setup job or runtime download is needed.
Until a public image is verified, build from this checkout:

```sh
export CWE_MCP_IMAGE=cwe-mcp:local
docker build -t "$CWE_MCP_IMAGE" .
```

Supply `OPENAI_API_KEY` and a distinct, long random `CWE_MCP_BEARER_TOKEN`
in the runtime environment through your secret manager. Do not pass values on
the command line. Choose **one** launch method:

```sh
docker run --rm --read-only -p 127.0.0.1:8000:8000 \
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
readiness nor lookup spends money. Anonymous MCP and the public page are unavailable.

**Privacy and access.** Docker administrators can inspect container environments.
Avoid sharing `docker inspect` or rendered `docker compose config` output. Compose
can read `.env` implicitly; use a trusted directory. Recreate the container to
rotate credentials. For remote use, terminate HTTPS at a trusted reverse proxy,
preserve Host, Origin and Authorization, and disable request body, query and
header logging. Keep the probe's loopback Host alongside the public authority:

```sh
export CWE_MCP_HTTP_ALLOWED_HOSTS='["cwe.example.org","127.0.0.1:8000"]'
```

Include a nonstandard external port in the public authority if clients send it.
Set `CWE_MCP_HTTP_ALLOWED_ORIGINS` only for trusted, exact origins. Compose
forwards the listed variables; with `docker run`, add `-e NAME` for each override.

**External processing and cost.** Keyword queries stay local. Semantic and hybrid
search can send queries to OpenAI. [Classification](#classify-a-report) requires
`live: true` and can send report text, context and catalog evidence for embedding
and reasoning. Only submit authorized data. The image uses these estimates as of
2026-12-26 ([check current prices](https://developers.openai.com/api/docs/pricing/)):

| Stage | Model | USD per million input / output tokens | Per-call budget |
| --- | --- | --- | --- |
| Embedding | `text-embedding-3-small`, 1,536 dimensions | $0.02 / n/a | $0.001 |
| Reasoning | `gpt-5.4-mini` | $0.75 / $4.50 | $0.04 |

The image allows one attempt per stage and one concurrent paid call by default.
These limits do not cap daily spend. Keep the embedding model matched to the
bundled index. For another reasoning model set `CWE_MCP_REASONING_MODEL` and
all three `CWE_MCP_REASONING_` settings `PRICING_DATE` (YYYY-MM-DD),
`INPUT_USD_PER_MILLION` and `OUTPUT_USD_PER_MILLION`. Set `MAX_USD` under the
same prefix to cover both [token limits](#classify-a-report) at those prices.
Missing custom pricing or insufficient budgets prevent startup.

For a local stdio client, use the following command without a TTY or published
port. Disable Docker logging so it does not retain protocol output. The attached
client can still record messages.

```sh
docker run --rm -i --read-only --log-driver=none --no-healthcheck \
  -e OPENAI_API_KEY -e CWE_MCP_TRANSPORT=stdio "$CWE_MCP_IMAGE"
```

Other CLI commands remain available, for example `docker run --rm "$CWE_MCP_IMAGE" catalog get 532`.
See [builds, updates, rollback and data refresh](distribution/README.md).

## Install from source

On macOS or Linux, install a [current version of uv](https://docs.astral.sh/uv/getting-started/installation/)
with stable Python 3.15 support. Then run:

```sh
git clone https://github.com/st3fan/cwe-mcp.git
cd cwe-mcp
uv python install 3.15
uv sync --locked
uv run cwe-mcp --help
uv run cwe-mcp --version
```

## Build once, then look up entries offline

Download and verify the [MITRE CWE 5.1 release](https://cwe.mitre.org/data/xml/cwec_v5.1.xml.zip):

```sh
uv run cwe-mcp catalog build --version 5.1
```

The command prints the verified manifest as JSON. The default catalog root is
`~/.local/share/cwe-mcp/catalog`. To use another location, set
`CWE_MCP_CATALOG_DIR` to an absolute directory path for both commands. The CLI
does not read `.env` or application configuration files. No credentials are required.

After installation, use either form of the identifier. `get` defaults to 5.1:

```sh
uv run --offline cwe-mcp catalog get CWE-79
uv run --offline cwe-mcp catalog get 1023 --version 5.1
```

The JSON result includes the release `version`, MITRE `url`, `record` and its
`external_references`. Check `record.kind`, `record.status` and `record.mapping`
for the entry type, lifecycle and MITRE's usage, reasons and guidance.
`eligibility` is `eligible`, `review_required` or `excluded`. For example,
CWE-1023 requires review of the mapping notes. Discouraged, prohibited,
deprecated and obsolete entries, groupings and views remain available for
lookup but are excluded from recommendations.

Only `catalog build` contacts MITRE. Lookup never downloads or repairs files,
follows references or sends IDs to a service. Live embedding and classification
commands contact OpenAI. Invalid IDs, unsupported versions and missing or corrupt
files produce a nonzero exit status and a diagnostic on stderr.

## Run the MCP server

Both transports require the catalog, a [hybrid index](#preview-a-hybrid-index),
`OPENAI_API_KEY`, [embedding settings](#preview-a-hybrid-index) and
[reasoning settings](#classify-a-report). Set dated prices and budgets that
cover one 4,096-byte embedding query and one reasoning request at the configured
input and output token limits. Startup verifies both indexes against the catalog
without contacting OpenAI. The offline catalog CLI needs no API key.

Configure a local MCP client to launch the installed
`cwe-mcp` executable with the argument `serve`. Use the absolute path to
`.venv/bin/cwe-mcp` for a source installation. Pass environment variables
through the client, including `CWE_MCP_CATALOG_DIR` if using a custom location.
The process runs as the launching user. `CWE_MCP_TRANSPORT` defaults to `stdio`.
It listens on no port and reserves stdout for protocol messages. Each UTF-8
message must fit in 64 KiB including the newline. Oversize input closes stdio.

Call `get_cwe` with `{"identifier":"CWE-79"}` to return the same structured
record as `catalog get`. The server verifies the catalog once at startup and
never downloads data or sends lookups to a provider. Restart to load changes.

Call `search_cwe` with `{"query":"Zip Slip","limit":5}` for local keyword
search. `limit` defaults to 10 (1–50). Explicit `mode` values `semantic` and
`hybrid` allow paid OpenAI embedding of the normalized query when needed.
Queries must fit in 4,096 UTF-8 bytes. Check each hit's mapping eligibility.

Call `classify_vulnerability` only with permission to send the report and
catalog evidence to OpenAI for paid processing. For example:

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
128). Calls requiring OpenAI also share `CWE_MCP_REASONING_CONCURRENCY`
(default 1, maximum 16). Excess calls return `busy` without queuing. These
limits apply per process. Provider budgets apply per call, not per day.
Client cancellation can interrupt pending work. A retry may incur new charges
even if the client never received the original answer.

### Streamable HTTP

Set `CWE_MCP_TRANSPORT=http` and supply `CWE_MCP_BEARER_TOKEN` through the
environment before starting `cwe-mcp serve`. Generate a long random token
distinct from the OpenAI key. Configure the client for Streamable HTTP at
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

## Catalog integrity and layout

The build checks the ZIP against the [project's SHA-256 pin](src/cwe_mcp/catalog_store.py)
before reading its single XML member. It limits the download to 8 MiB and XML
to 32 MiB. It checks the release, schema, records and links without fetching
schemas or performing full XSD validation. The pin identifies the reviewed
download; it is not a MITRE signature. A new version or digest requires review
and a full import check. Do not use `latest` or supply a URL.

The build stages and verifies four files before publishing the `5.1/` directory:

- `entries.jsonl`: UTF-8 records in numeric CWE ID order, with markup converted to plain text.
- `references.jsonl`: cited sources in external reference ID order, separate from CWE IDs.
- `CWE-TERMS.txt`: MITRE's copyright and license. Keep it with every copy.
- `manifest.json`: format version 1, source URL, release version and date, ZIP SHA-256,
  record counts by type and SHA-256 checksums for the other three files.

Each lookup verifies the local files, counts and links. Keep the directory
under trusted control: local checksums detect corruption, not replacement of
both the data and its manifest. A repeat build reuses identical files and never
overwrites a different release directory. If a build fails, keep the old data,
build into a fresh root and verify lookup there before switching over.
Keep downloaded and generated files out of Git.

Maintainers can [assemble and verify the distribution bundle](distribution/README.md)
offline from a catalog and its matching hybrid index.

## Search the catalog offline

After installing the catalog, build once and pipe a query to the CLI:

```sh
uv run --offline cwe-mcp index build --version 5.1 --mode keyword
printf 'Zip Slip' | uv run --offline cwe-mcp catalog search --limit 5
```

Search reads up to 4,096 UTF-8 bytes from standard input, including newlines.
The default limit is 10 (1–50). `truncated` indicates additional hits. A
standalone numeric ID or `CWE-` ID resolves locally. Exact names and aliases
come first, including both CWE-23 and CWE-59 for “Zip Slip”. Positive BM25
matches follow, breaking ties by numeric ID. An empty list means no matches.
Search includes excluded entries; check status and eligibility before mapping.

The immutable index lives at `indexes/5.1/` under the catalog root. Set
`CWE_MCP_INDEX_DIR` to an absolute path to select another index directory.
Use a fresh path for changes. The builder stages and verifies files before
publishing and reuses an identical collection. The manifest binds the local
catalog digest, ordered IDs and text hashes, preparation, tokenizer, BM25
settings, library versions, count and file checksums. Keep the catalog and
index under trusted control. A missing or incompatible index fails search
without affecting `catalog get`. Neither command rebuilds files.

`fields-v1` uses ascending IDs. For weaknesses it joins name, aliases in
source order, description and extended description; for groupings and views
it joins name with summary or objective. It applies NFC normalization, trims
and collapses whitespace per field, skips empty fields, joins with newlines
and rejects rows over 4,096 bytes. `unicode-words-v1` case-folds and splits
on non-alphanumeric characters. `bm25.json` stores the sorted vocabulary and
sparse Lucene BM25 scores, without executable serialization.

## Preview a hybrid index

Choose a fresh path. Previewing sends nothing, needs no credentials and
writes no files. Set the rate and its date from [OpenAI pricing](https://developers.openai.com/api/docs/pricing/)
to see a dollar estimate. The following values illustrate a single build:

```sh
export CWE_MCP_INDEX_DIR="$HOME/.local/share/cwe-mcp/hybrid-5.1"
export CWE_MCP_EMBEDDING_PRICING_DATE=2026-12-26
export CWE_MCP_EMBEDDING_USD_PER_MILLION=0.02
export CWE_MCP_EMBEDDING_MAX_USD=0.02
uv run --offline cwe-mcp index build --version 5.1 --mode hybrid
```

After approval, supply `OPENAI_API_KEY` through the environment and append
`--live` to generate the index. Only the normalized `fields-v1` rows go to
the OpenAI embeddings endpoint. Selected prose can include inline URLs or
examples. The builder does not append code, example sections, external
references, evaluation cases or labels. It verifies returned row indices,
then stores unit vectors in `vectors.f32` (row-major little-endian float32,
no pickle or embedded header). The manifest binds model, dimensions and
ordered vector hashes to the same rows as BM25. A repeat build verifies and
reuses the collection. A keyword-only directory cannot pass hybrid checks.

All embedding limits use the `CWE_MCP_EMBEDDING_` prefix, independently of
reasoning. `MODEL` and `DIMENSIONS` currently accept only `text-embedding-3-small`
and 1536. Changing either requires explicit support and a new index. Live
requests require dated pricing and `MAX_USD`. Each batch contains up to 32
rows (128 KiB total). `CONCURRENCY` defaults to 1 (maximum 4), `MAX_REQUESTS`
to 50, `RETRIES` to 0 (maximum 2), `TIMEOUT_SECONDS` to 30 per attempt and
`MAX_SECONDS` to 300 for the session. The preview includes all retries. The
builder reserves one token per input byte before each attempt, reconciles
known usage and retains reservations for unknown usage. Limits apply per
invocation. Estimates depend on supplied prices and are not billing records.
Failure cancels pending batches and leaves the previous directory intact.

## Search with embeddings

With a verified hybrid index and the live settings above, explicitly selecting
`catalog search --mode semantic` or `--mode hybrid` sends your normalized
query to OpenAI. Do not include sensitive data. Standalone IDs and inputs
without word tokens stay local. Missing vectors and provider failures produce
errors, never a silent keyword fallback. `--mode keyword` remains the default.

Exact names and aliases stay first. Semantic search compares every unit
vector and keeps cosine similarities above 0.35. Hybrid search combines the
top 50 positive BM25 hits and top 50 qualifying semantic hits. Each channel
contributes 1 / (60 + rank). A hit at 50 in both can beat a single-channel
first place. Without exact or qualifying hits the list is empty. Neither
these experimental thresholds nor high ranks imply a supported mapping.

The candidate engine filters excluded entries before ranking each channel.
Its optional expansion experiment also considers the five highest-ranked
weaknesses **before** filtering as seeds. It follows `ChildOf` links in
view 1000 one hop in either direction, visiting up to 50 distinct non-seeds
in catalog order. Neighbors with query evidence can contribute ranks beyond
50 and receive one 25% boost to their own reciprocal-rank sum, regardless
of path count. They have no guaranteed slots. Hits preserve mapping notes,
channel ranks and traversal direction. Compare expansion against plain fusion
before selecting a candidate strategy.

## Classify a report

**`classify --live` sends data to OpenAI and incurs charges.** Supply a verified
hybrid index, `OPENAI_API_KEY` and the [embedding settings](#preview-a-hybrid-index).
Set the reasoning model and limits separately. Check [current prices](https://developers.openai.com/api/docs/pricing/)
before using these example USD rates per million tokens:

```sh
export CWE_MCP_REASONING_MODEL=gpt-5.4-mini
export CWE_MCP_REASONING_PRICING_DATE=2026-12-26
export CWE_MCP_REASONING_INPUT_USD_PER_MILLION=0.75
export CWE_MCP_REASONING_OUTPUT_USD_PER_MILLION=4.50
export CWE_MCP_REASONING_MAX_USD=0.04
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
- `no_candidates`: retrieval found no permitted candidates. No reasoning call ran.

Any invalid recommendation rejects the entire answer. Eligibility and membership
checks cannot verify the truth of an explanation. Treat output as untrusted text.
Invalid input, missing consent, artifact problems, `configuration_error`,
`retrieval_failure`, `provider_failure`, `invalid_output`, `limit_reached` or `busy`
produce a nonzero exit and a diagnostic on stderr instead of a classification.

Optional `CWE_MCP_REASONING_` settings: `MAX_REQUESTS` (1), `RETRIES` for transient
errors (0, maximum 2), `TIMEOUT_SECONDS` per reasoning attempt (30), `MAX_SECONDS`
across both stages (60), `CONCURRENCY` per shared classifier (1, maximum 16),
`MAX_INPUT_TOKENS` (32,768) and `MAX_OUTPUT_TOKENS` (2,048). Raise both the
request and cost limits if enabling retries. The serialized request plus 256
bytes of framing must fit the input allowance at one token per byte. Excess
input fails without truncation. Each stage reserves its own estimated maximum
before sending and keeps the reserve for unknown usage. Both budgets apply per
invocation; cancellation cannot guarantee that OpenAI stops work or billing.

## Check cases and score predictions offline

After building the catalog, run this from the repository root:

```sh
uv run --offline cwe-mcp eval check
```

The [review guide](evaluations/README.md) explains how to label the 100
synthetic cases without seeing the draft answers. The 25 paraphrases test
wording changes separately. The command reports eligibility, exclusions and
possible text overlap as JSON. A successful check does not approve any labels,
score predictions or call a model. The dataset lives in the checkout, outside
the wheel. Pass `--dataset /path/to/evaluations/v1` from another directory.

Once you have independently approved cases and [saved runs](evaluations/README.md#score-saved-runs),
score one method or compare both on the same inputs:

```sh
uv run --offline cwe-mcp eval score direct.json
uv run --offline cwe-mcp eval score direct.json --compare grounded.json
```

Both commands use local files only. The scorer rejects unreviewed or stale
cases. To exercise a paired comparison without approving any benchmark labels
or installing the catalog, run `uv run --offline pytest -k paired_saved_runs`.

## Preview a retrieval comparison

`uv run --offline cwe-mcp eval retrieval` previews the clean development
inputs, controls and embedding budget without needing an index or API key.
Read the [comparison guide](evaluations/README.md#compare-retrieval-methods)
before approving a live run. It compares keyword, semantic, hybrid and
hierarchy-expanded candidates at 5, 10 and 20 without calling a classifier.

## Preview a matched classification comparison

```sh
uv run --offline cwe-mcp eval baseline --repetitions 3
uv run --offline cwe-mcp eval grounded --repetitions 3
```

Both commands print plans without credentials, network access or run files. Zero
slots means no reviewed, clean cases are available in the selected split.
The [direct baseline](evaluations/README.md#collect-a-direct-baseline) relies on
the model's own knowledge. The [grounded run](evaluations/README.md#collect-a-matched-grounded-run)
adds retrieval and checks every choice against the catalog. Review both budgets
before requesting approval for a paid run. Only `--live` opts in. The `uv`
flag `--offline` controls package downloads, not the program's network access.

## Contributor checks

Run these from the repository root with Python 3.15. GitHub Actions runs the
same checks on Linux and macOS. The tests use no external services.

```sh
uv lock --check
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run mypy src tests distribution
uv run pytest
uv build
```

To check the wheel in an isolated environment after a clean build:

```sh
uvx --isolated --python 3.15 --from dist/*.whl cwe-mcp --version
```

## License

The project code uses the [Apache License 2.0](LICENSE). Third-party software
retains its own licenses. MITRE's [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html)
apply separately to CWE content. The Python package includes the
[MITRE notice](src/cwe_mcp/CWE-TERMS.txt), not the catalog itself.
