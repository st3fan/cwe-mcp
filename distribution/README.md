# Docker image and CWE data bundle

To match CI, build from the repository root with Docker BuildKit on Linux
x86_64 (`linux/amd64`):

```sh
docker build -t cwe-mcp:test .
docker run --rm --network=none --read-only cwe-mcp:test catalog get 532
uv run --locked python distribution/check_image.py
```

The last command needs Docker Compose and a free loopback port 8000. It checks
both launch methods with synthetic credentials and an MCP client. CLI and
invalid startup checks run alongside the server tests. The invalid Compose
cases use a separate project and never bind the server port.

For inference, the test mounts a simulated transport
read-only and maps the OpenAI hostname to loopback. Both providers build
synthetic indexes in one disposable volume and restart without networking
on read-only mounts. The harness checks search and classification over HTTP and
stdio and submits a synthetic report through the opt-in page. Neither provider
receives live requests. The test transport is never copied into the image.

No build step needs credentials. The Dockerfile pins Python and uv by image
index digest, installs locked runtime wheels, builds the application offline
and verifies the [versioned data release](https://github.com/st3fan/cwe-mcp/releases/tag/data-cwe-5.1-r1).
The runtime keeps [notices](NOTICES.txt) and the verified data, without uv,
the archive, test harness or development dependencies.

To supply the same archive locally, place only `cwe-5.1-r1.tar` in a directory
and add `--build-context cwe-data=/absolute/path/to/directory` to `docker build`.
Both paths enforce the same pin. Refresh the versioned URL and filenames in
the Dockerfile when changing data revisions.

The build reads only the catalog from `cwe-5.1-r1.tar` and generates BM25
offline. The runtime image contains no embeddings. Future bundles need only
the four catalog files.
The [SHA-256 pin](bundle.sha256) is part of the source tree. Keep the archive
and generated data out of Git. Installing or repacking requires neither an API
key nor a network connection after [source setup](../DEVELOPING.md#install-from-source).

## Image tags

The [CI workflow](../.github/workflows/ci.yml) publishes `ghcr.io/st3fan/cwe-mcp`
after the application and Linux AMD64 image checks pass:

| Event | Docker tags |
| --- | --- |
| Push to `main` with a non-documentation change | `develop` |
| Publish a stable GitHub Release tagged `v1.2.3` or `1.2.3` | `1.2.3` and `latest` |
| Pull request, tag push alone, prerelease or data release | None |

Pull requests and pushes to `main` skip CI and publishing when every changed
file ends in `.md` or `.markdown` or is `docs/header.webp`. Any other change
in the same diff triggers the normal workflow.

Use three numeric version components without leading zeros or suffixes. Publish
from the intended release commit. Each stable release moves `latest`, even for
an older maintenance line. `develop` moves independently of `latest`.

CI exports the tested image without rebuilding it, verifies its platform and
Docker health check offline and records the manifest digest. Only the publishing
job can write packages. It checks the downloaded image against that digest,
publishes the version before moving `latest` and verifies each remote tag. Check the
workflow summary for the verified references. Publication does not change
package visibility or deploy the image.

## Updates and rollback

The [Compose example](../compose.yaml) defaults to `ghcr.io/st3fan/cwe-mcp:latest`.
It also accepts a local build or a full GHCR reference via `CWE_MCP_IMAGE`.
Until a stable release includes startup indexing, select the matching `develop`
image or build locally. **Before upgrading**, save your old image digest,
Compose files, volume names and model versions. Runtime pricing dates, prices
and USD ceilings are removed for both providers; old settings no longer cap
use. Set monetary limits at the provider where available.

**Rename `CWE_MCP_REASONING_*` to `CWE_MCP_CLASSIFICATION_*`** in both your
environment and Compose files before upgrading. The server ignores the old
names, so custom limits revert to defaults. Without `CWE_MCP_CLASSIFICATION_MODEL`,
the OpenAI image uses `gpt-5.4-mini`. oMLX and source installations require
an explicit classification model to start the server.

`CWE_MCP_INDEX_ON_STARTUP` is removed, with no replacement switch. Even an old
`false` value does not prevent automatic builds: a cache miss sends public
catalog text to the provider and can incur charges. Enabled model checks now
run once per model pair, not every launch. Already checked warm restarts work
offline; failed or interrupted attempts block both probes and builds before
API calls. Prebuilt read-only deployments should disable probes unless that
pair has already passed checks in the same cache.

Choose the applicable migration path:

- From 0.1.0 with OpenAI or a fresh oMLX installation, add a persistent volume
  at `/index` and [allow automatic creation or prebuild](../ABOUT.md#catalog-index-cache).
  The new image no longer includes OpenAI vectors. A missing index on a
  read-only mount fails before calling either API.
- OpenAI profile cache keys are unchanged. oMLX no longer uses
  `CWE_MCP_EMBEDDING_REVISION`; leftover values are ignored. An old
  revision-keyed directory stays untouched. The new key can require one build,
  protected by the same persistent restart guard. Changing the old revision
  value cannot select a new cache or bypass a blocked attempt.
- For a compatible fixed-path volume, retain the old Compose
  files, project name, read-only `omlx-index:/index:ro` mount, provider settings
  and `CWE_MCP_INDEX_DIR=/index/5.1`, with model probes disabled. This exact
  path overrides cache selection. A revision-bound or otherwise incompatible
  index is rejected, not overwritten: preserve it for rollback, then manually
  prebuild into a fresh directory or unset the exact path and use a fresh cache
  volume. With `docker run`, select the actual volume and path explicitly.

For blocked or unrecoverable caches, follow the [manual reset instructions](../ABOUT.md#recover-a-failed-build).
Stop the service first and remove only its dedicated index volume, never all
Compose volumes. This loses all cached indexes and checks there; the next
start calls the provider again.

For deployments, record the known-good image digest and use
`ghcr.io/st3fan/cwe-mcp@sha256:…` with the full digest. To upgrade, set the new
reference, run `docker compose pull` and `docker compose up -d --wait`, then
repeat the [authenticated lookup](../ABOUT.md#run-with-docker). To roll back,
restore the previous reference, Compose files, volume and model versions and
repeat. With `docker run`, pull the chosen digest, stop the old container and
recreate it with the old settings. Do not remove volumes needed for rollback.

## Before announcing a public image

1. Check the GHCR package visibility. If private, obtain separate approval
   before changing it. Check provider charges, the data pin and notices.
2. On Linux x86_64 with no registry credentials, run `docker buildx imagetools
   inspect "$CWE_MCP_IMAGE"`. Compare the manifest digest with the one recorded
   by CI and confirm `docker pull --platform linux/amd64 "$CWE_MCP_IMAGE"` works
   anonymously.
3. With separate approval for build charges, run the [OpenAI quick start](../README.md#openai)
   using that image. Confirm healthy startup, offline restart, authenticated lookup,
   anonymous denial and shutdown. Do not announce availability until these pass.

## Verify the archive and prepare a catalog-only revision

From the repository root, put the reviewed archive in a working directory
outside the checkout. Set `work` to that directory. Use fresh output paths:

```sh
.venv/bin/python distribution/bundle.py install "$work/cwe-5.1-r1.tar" "$work/data"
.venv/bin/python distribution/bundle.py pack "$work/data/5.1" "$work/first.tar"
.venv/bin/python distribution/bundle.py pack "$work/data/5.1" "$work/second.tar"
cmp "$work/first.tar" "$work/second.tar"
```

`install` checks the pin before reading the tar, extracts four regular catalog
files in order and rejects extra members. Only for the exact revision 1 digest
does it ignore the three trailing legacy index files. It verifies the catalog,
builds and verifies the keyword index, then publishes the staged data.
`pack` takes the catalog version directory, normalizes USTAR headers (UID, GID and time
zero, mode 0444), checks the result by installing a temporary copy and prints
the candidate digest. It never updates the pin.

## Provenance of revision 1

The [MITRE CWE 5.1 ZIP](https://cwe.mitre.org/data/xml/cwec_v5.1.xml.zip)
dated 2026-12-16 yields 985 weaknesses, 431 groupings, 63 views and 1,083
external references. The catalog and vector generation runs preceded the
[catalog commit](https://github.com/st3fan/cwe-mcp/commit/e0fddc3ed8ba55a150766337924756c9f05eb698)
and [embedding commit](https://github.com/st3fan/cwe-mcp/commit/bd650a143698dc02f1c84286e70ae04aaf2639d4), respectively. The
catalog and BM25 rebuild using the frozen vectors on
[the packaging base](https://github.com/st3fan/cwe-mcp/commit/951c8194e129cf0f9066f6f7f45164f662a746ea)
matched every original file byte for byte.

On 2026-12-26 the OpenAI Python SDK 3.76.1 sent only 1,479 public `fields-v1`
catalog rows to `text-embedding-3-small`. The index stores 1,536-dimensional
unit vectors as little-endian float32. BM25 uses `unicode-words-v1`, bm25s
0.3.17 (Lucene, k1 1.5, b 0.75) and NumPy 2.5.5. Both manifests use format 1.

| Input or output | SHA-256 |
| --- | --- |
| MITRE ZIP | `e04ddb2205652ad60d85116333e20b88f136229b9207b34b6b43dcff15257a56` |
| `5.1/manifest.json` | `50f8ee77c38bd68c16e229c4f9c93acd68f024cd65f346ebb2bfb2d926a392c9` |
| `indexes/5.1/manifest.json` | `df2dfc31286f19f56fff9a1f94374eee7011b351a1b04bb2eca3a91cef6b77b6` |
| `cwe-5.1-r1.tar` (16,414,720 bytes) | `d654d73a08e223103408a67f8a6403586a51da4d8b87af243642ac07a5aac6b6` |

The catalog manifest covers `entries.jsonl`, `references.jsonl` and
`CWE-TERMS.txt`. The index manifest binds `bm25.json` and `vectors.f32` to
the catalog manifest, ordered rows and model. No user reports are inputs.

## Redistribution and refresh

- Keep `5.1/CWE-TERMS.txt` with every copy. [MITRE's license](https://cwe.mitre.org/about/termsofuse.html)
  permits copying with its copyright designation and license. The project's
  [Apache-2.0 license](../LICENSE) covers the code separately.
- For a refresh, review the [source pin](../DEVELOPING.md#catalog-integrity-and-layout)
  and rebuild the catalog. Do not include provider outputs. Use a new
  data revision. Compare two clean assemblies, review the notices and digests,
  and update the provenance and pin together. Test installation from that pin.
- Obtain separate approval for the exact tag, source commit and asset. Use a
  dedicated GitHub Release (revision 1: `data-cwe-5.1-r1`) with
  `--prerelease --latest=false` to keep data out of the application channel.
  Download the versioned asset afresh and verify it with `install` before using
  it in image builds. Never replace a published asset or use a latest URL.
