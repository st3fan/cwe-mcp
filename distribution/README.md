# Docker image and CWE data bundle

Build from the repository root with Docker BuildKit on Linux AMD64 or ARM64:

```sh
docker build -t cwe-mcp:test .
docker run --rm --network=none --read-only cwe-mcp:test catalog get 532
uv run --locked python distribution/check_image.py
```

The last command needs Docker Compose and a free loopback port 8000. It checks
both launch methods with synthetic credentials and an MCP client. First it tests
the unmodified image. For inference, the test mounts a simulated transport
read-only and maps the OpenAI hostname to loopback. The OpenAI fixture uses the
bundled CWE-532 vector. The [oMLX configuration](../ABOUT.md#run-with-omlx)
builds a separate index with synthetic vectors in a disposable volume, then
serves it read-only. The harness checks search and classification over HTTP and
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

`cwe-5.1-r1.tar` freezes the catalog and both search indexes for image builds.
The [SHA-256 pin](bundle.sha256) is part of the source tree. Keep the archive
and generated data out of Git. Installing or repacking requires neither an API
key nor a network connection after [source setup](../DEVELOPING.md#install-from-source).

## Image tags

The [CI workflow](../.github/workflows/ci.yml) publishes `ghcr.io/st3fan/cwe-mcp`
after the application checks and both native image tests pass:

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

CI combines the tested Linux AMD64 and ARM64 images without rebuilding them.
The assembly log records both platform digests and the multi-platform digest.
Only the publishing job can write packages. It publishes the version before
moving `latest` and checks each tag against the assembled digest. Check the
workflow summary for the verified references. Publication does not change
package visibility or deploy the image.

## Updates and rollback

The [Compose example](../compose.yaml) defaults to `ghcr.io/st3fan/cwe-mcp:latest`.
It also accepts a local build or a full GHCR reference via `CWE_MCP_IMAGE`.
For deployments, record the known-good multi-platform digest and use
`ghcr.io/st3fan/cwe-mcp@sha256:…` with the full digest. To upgrade, set the new
reference, run `docker compose pull` and `docker compose up -d --wait`, then
repeat the [authenticated lookup](../ABOUT.md#run-with-docker). To roll back,
restore the previous reference and repeat. With `docker run`, pull the chosen
digest, stop the old container and recreate it. The default data travels with
the image. For oMLX, keep the matching index volume and model revision for
rollback. A new catalog or embedding profile needs a separate index build.

## Before announcing a public image

1. Check the GHCR package visibility. If private, obtain separate approval
   before changing it. Check dated prices, the data pin and notices.
2. In a clean environment with no registry credentials, inspect the full image
   reference with `docker buildx imagetools inspect "$CWE_MCP_IMAGE"`. Record
   the index digest and compare both Linux platform digests with the tested
   AMD64 and ARM64 builds. Pull anonymously on each platform.
3. Run the [quick start](../README.md#docker-compose) using that image and
   only the two credentials. Confirm healthy startup, authenticated lookup,
   anonymous denial and shutdown. Do not announce availability until these pass.

## Verify and reproduce the archive

From the repository root, put the reviewed archive in a working directory
outside the checkout. Set `work` to that directory. Use fresh output paths:

```sh
.venv/bin/python distribution/bundle.py install "$work/cwe-5.1-r1.tar" "$work/data"
.venv/bin/python distribution/bundle.py pack \
  "$work/data/5.1" "$work/data/indexes/5.1" "$work/repacked.tar"
cmp "$work/cwe-5.1-r1.tar" "$work/repacked.tar"
```

`install` checks the pin before reading the tar, accepts only the seven expected
regular files in order and checks both manifests before moving the staged data
into place. `pack` also accepts the original catalog version directory and hybrid
index directory. It verifies them, normalizes USTAR headers (UID, GID and time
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
- The vectors are static API output for catalog search. No model weights or
  API access are distributed. The [OpenAI Services Agreement](https://openai.com/policies/services-agreement/)
  (§§3–4, 17) assigns output rights and restricts competing model development.
  This index trains no model. The [Service Terms](https://openai.com/policies/service-terms/)
  discuss distribution of API output (§1) and forbid redistribution of licensed
  modules (§10). The project builds the index from API responses. It includes
  no OpenAI-supplied module. The [publication policy](https://openai.com/policies/sharing-publication-policy/)
  does not specifically address vector indexes. Confirm the generating account's
  terms and resolve any additional restrictions before uploading.
- For a refresh, review the [source pin](../DEVELOPING.md#catalog-integrity-and-layout)
  and rebuild the catalog. A [new embedding run](../DEVELOPING.md#preview-a-hybrid-index)
  costs money, requires approval and can produce different bytes. Use a new
  data revision. Compare two clean assemblies, review the notices and digests,
  and update the provenance and pin together. Test installation from that pin.
- Obtain separate approval for the exact tag, source commit and asset. Use a
  dedicated GitHub Release (revision 1: `data-cwe-5.1-r1`) with
  `--prerelease --latest=false` to keep data out of the application channel.
  Download the versioned asset afresh and verify it with `install` before using
  it in image builds. Never replace a published asset or use a latest URL.
