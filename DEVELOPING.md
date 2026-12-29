# Developing cwe-mcp

To run the server with automatic catalog indexing, use the
[OpenAI Compose quick start](README.md#openai). See the [usage guide](ABOUT.md)
for MCP tools, authentication and classification.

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
offline from the verified catalog alone.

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

These examples use the default OpenAI provider. For oMLX use the
[local model and index settings](ABOUT.md#run-with-omlx) instead.

Choose a fresh path. Previewing sends nothing, needs no credentials and
writes no files. It reports the rows and technical request limits, not a dollar
budget. Neither provider needs runtime pricing settings:

```sh
export CWE_MCP_INDEX_DIR="$HOME/.local/share/cwe-mcp/hybrid-5.1"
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

For a profile-keyed cache, unset `CWE_MCP_INDEX_DIR` and set an absolute
`CWE_MCP_INDEX_CACHE_DIR`. This leaves keyword search on `indexes/5.1`.
`serve` [automatically builds on a miss](ABOUT.md#catalog-index-cache), without
a switch, after local checks and the persistent restart guard. In source installs
`CWE_MCP_BUILD_MAX_REQUESTS` and `CWE_MCP_BUILD_MAX_SECONDS` override the
corresponding embedding limits for catalog builds only. Startup always sets
retries to zero. For prebuilt read-only caches, disable model probes unless
the selected pair has already passed checks in that cache.

Query embedding limits use the `CWE_MCP_EMBEDDING_` prefix, independently of
[classification settings](ABOUT.md#classify-a-report). In OpenAI mode `MODEL`
and `DIMENSIONS` accept only `text-embedding-3-small`
and 1536. Changing either requires explicit support and a new index. Each batch
contains up to 32 rows (128 KiB total). `CONCURRENCY` defaults to 1 (maximum 4), `MAX_REQUESTS`
to 50, `RETRIES` to 0 (maximum 2), `TIMEOUT_SECONDS` to 30 per attempt and
`MAX_SECONDS` to 300 for the session. The preview includes all retries. The
input/context check conservatively counts one token per UTF-8 byte. Limits
apply per invocation; there are no runtime USD ceilings or reservations.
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
inputs, controls and evaluation embedding budget without needing an index or API key.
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
Evaluation-only pricing and budget controls and saved result formats are
unchanged; they are separate from runtime settings and do not cap deployments.

For [the pinned evaluation](https://github.com/st3fan/cwe-mcp/issues/54), keep
the original image and index digests. A run on a newer image is a separate
comparison. Preview and approve its OpenAI catalog build separately, record
the image digest, catalog and hybrid manifest hashes, model and observed build cost,
then mount that same volume at `/index:ro` for grounded runs and MCP checks
with model probes disabled. A read-only cache miss fails before provider calls.
Do not count indexing against evaluation query budgets.

## Compare oMLX classification models without search

After [building the catalog](#build-once-then-look-up-entries-offline), preview
the benchmark from the repository root. Replace the examples with exact model
IDs from your server or gateway. No index, embedding model or MCP server is needed.

```sh
uv run scripts/benchmark_classification.py \
  MacBookPro/Qwen3.5-9B-MLX-8bit MacBookPro/Qwen3.8-27B-oQ4e-fp16-mtp
```

To run it, set `OMLX_BASE_URL` and `OMLX_API_KEY` as in the
[oMLX setup](ABOUT.md#run-with-omlx) and add `--live` after the script name.
The script always selects oMLX. It finishes one model before starting the next.
Each model gets one separate warmup report (180-second timeout), then ten
synthetic reports with the same ten fixed CWE candidates per case across models.
Measured calls use the normal classification limits. A failed warmup skips that
model. Any failure gives a nonzero exit after the comparison.

Timing covers the MCP classifier's evidence formatting, gateway round trip and
mapping validation. The median and nearest-rank p95 include validated answers
and abstentions only. With ten or fewer successes, p95 is the slowest success.
Token totals include all measured attempts, even failed ones. `?` means unknown
usage and `+?` marks partial totals. Warmup contributes to neither statistic.
The gateway may cache prompts between runs. These scenarios compare performance
and show ranked IDs, without scoring accuracy or using the formal evaluation set.

## Test the web interface offline

Run `uv run --locked pytest tests/test_server.py` to exercise HTTP with the
form disabled and enabled. The tests use a small catalog, fake credentials
and a simulated OpenAI transport. They verify MCP authentication in both
modes, form limits, escaped output, cancellation and recovery. The
[image checks](distribution/README.md) repeat the opt-in and quota checks
with Docker and Compose on the full catalog.

For a browser check after building `cwe-mcp:test`, use the test-only override
from the repository root. It mounts a simulated provider and maps the OpenAI
hostname to loopback. Use a separate project so synthetic vectors cannot be
reused by a deployment.

```sh
export CWE_MCP_IMAGE=cwe-mcp:test CWE_MCP_WEB_ENABLED=true
export OPENAI_API_KEY=example-key CWE_MCP_BEARER_TOKEN=example-token
docker compose -p cwe-simulated -f compose.yaml -f distribution/compose.simulated.yaml up -d --wait
```

Open `http://127.0.0.1:8000/`. The fixture expects this exact synthetic report:

> The audit log stores plaintext passwords for every successful login. private-report

Use Tab and Enter to submit. Check that CWE-532 appears before CWE-779, that
**Edit report** restores the input and that **Classify another** clears it.
Check a narrow window as well. Stop the test containers and clear the example
settings when finished:

```sh
docker compose -p cwe-simulated -f compose.yaml -f distribution/compose.simulated.yaml down -v
unset OPENAI_API_KEY CWE_MCP_BEARER_TOKEN CWE_MCP_IMAGE CWE_MCP_WEB_ENABLED
```

## Contributor checks

Run these from the repository root with Python 3.15 on macOS or Linux.
GitHub Actions runs them only on Linux x86_64. The tests use no external services.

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
