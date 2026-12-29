# Reviewing evaluation cases

Start with [batch 01](v1/batches/01.jsonl). **Label the entire batch before
opening the answer key, a PR diff containing labels or any model predictions.**
The owner or another human who did not draft the answers can review them.
If you've already seen a batch's answers, ask another reviewer to label it.

## Label the facts first

1. Read each `description` with its optional `context`. For the first pass, hide
   the paraphrases. From the repository root, this prints just the originals:

   ```sh
   jq -r '[.family_id, .description, (.context // "")] | @tsv' evaluations/v1/batches/01.jsonl
   ```

2. Using only those facts and CWE 5.1, record the family ID, the most specific
   supported underlying weakness and why. Check the entry and its mapping notes
   with `uv run --offline cwe-mcp catalog get ID`. If the evidence cannot
   distinguish causes, abstain and say what is missing.
3. Distinguish other defensible labels for the same defect from independent
   weaknesses that would still need fixing. Note plausible answers that are too
   broad or assume details the report does not establish. Flag ambiguous wording,
   answer hints or duplicate scenarios. Then read each `paraphrase` with the same
   context and check that it preserves the facts and your answer.
4. After recording all ten judgments, compare just those ten rows with the draft.
   For batch 01, use `sed -n '1,10p' evaluations/v1/answers.jsonl`. Resolve
   differences using the catalog. If a dispute remains, record it rather than
   forcing agreement. Resolve any problems with these instructions before batch 02.

## Record the decision for this revision

Run `uv run --offline cwe-mcp eval check` after reconciling changes. Inspect
`families["001"]` in the JSON for family 001, for example. Check any listed
overlap sources. Only after independent review, replace that family's `review`
value in `answers.jsonl` with an object containing:

- `reviewer`: the independent reviewer's name or GitHub handle.
- `decision`: `approved` for agreement on the facts, both wordings when present,
  the complete key and any reported overlap, or `disputed` for unresolved issues.
- `revision`: the exact 64-character digest printed for that family.

Run the check again and review the diff. Leave untouched families at `null`.
Record corrections and decisions in a reviewed change. The digest binds the
dataset metadata, inputs, key (excluding `review`) and matching sources. Changes
make previous decisions `stale`; repeat review before updating the digest.
The checker cannot establish a person's independence or judge their reasoning.

## What the checker counts

Each UTF-8 JSON Lines input row represents one family. Its stable case IDs are
the three-digit `family_id` plus `-a` for the original and `-b` for the optional
second wording. Use only one wording and the optional context as model input.
Never pass labels, metadata, IDs or both wordings together. Keep the files in
ID order and never reassign families across splits.

| Split | Batches | IDs | Originals | Paraphrases |
| --- | --- | --- | ---: | ---: |
| Development | 01–06 | 001–060 | 60 | 15 |
| Held out | 07–10 | 061–100 | 40 | 10 |

The holdout is public. Reserve it for the final comparison. Do not tune on it
or inspect individual held-out predictions during development. Review it
separately. Each batch contains four `single`, two `cause` (root cause versus
consequence or abstraction), one `alternatives`, one `coexisting` and two
`insufficient` cases. Each split has paraphrases in all five groups.

The key uses numeric CWE IDs. Any `primary` member is acceptable; every
`coexisting` member is independently required. An `abstain` case expects neither.
`too_broad` and `too_specific` record incorrect choices, never recommendations.
`rationale` explains the judgment. Every expected ID must be eligible or have
`review_required` status with case-specific justification in `mapping_notes`
keyed by its decimal ID. Check that justification against MITRE's actual guidance.

The checker compares each wording and its context both separately and joined
as a retrieval query. It checks across splits and against weakness descriptions,
extended descriptions, observed examples and demonstrative examples.
It normalizes Unicode and case, ignores punctuation, and flags identical fields
or eight consecutive matching words. Sources identify the other input or the
catalog entry, field and one-based example number. `index:N` identifies the
one-based normalized field in `fields-v1`, including names and short aliases.
`index:row` checks the joined text, including across field boundaries. These
checks cover all entry types and run directly from the catalog without building
an index. They can miss semantic duplicates. The checker, both collectors and
the scorer use the same matches and review revisions.

`counts` groups families by split and challenge. `overlap` counts flagged
families independently of review status. Only current approvals with no matches
are `eligible` for the clean set. A match excludes the entire family on each
side, even after approval. Count each excluded family once. Missing or malformed
files and invalid mappings fail the check; zero eligible families is valid.

## Compare retrieval methods

Run `uv run --offline cwe-mcp eval retrieval` to preview the selection and
cost. The comparison uses every clean, approved development wording once.
With no eligible families it plans zero requests and refuses live collection.
Otherwise it adds two fixed controls, “Orchid gardening tips” and “zxqvtyzz”.
Keep these separate from the reviewed insufficient-evidence cases.

Use the [embedding settings](../DEVELOPING.md#preview-a-hybrid-index) and a verified
hybrid directory. For live retrieval and grounded evaluations only, set
`CWE_MCP_EMBEDDING_PRICING_DATE` (`YYYY-MM-DD`), `CWE_MCP_EMBEDDING_USD_PER_MILLION`
and `CWE_MCP_EMBEDDING_MAX_USD`. The server and index builder ignore these
values. Check the plan against your limits: the full development
set needs 77 requests before retries, more than the default 50. Get separate
approval for the selection, pricing and limits before adding `--live`. Live
collection sends each normalized wording with its optional context, or one
control, to OpenAI for embedding. It sends no keys from the dataset, labels,
review notes or held-out cases. There are no reasoning calls. Capture the JSON
on stdout; nonzero exit indicates failure or incomplete results.

Compare `results` at 5, 10 and 20. Each method ranks once to 20, then uses
prefixes. `latency_ms` includes the shared embedding time for each method
that needs it. `standalone_estimated_usd` estimates each method alone. Count
`shared_embedding` once for the run, including reservations for unknown usage.
Case diagnostics show candidate IDs, ranks, sources and traversal paths.
If a limit interrupts an embedding request or prevents its retry, the three
methods sharing that request report `provider_failure` with elapsed time.
Slots the run never attempted remain `missing` with no latency.

Quality metrics average wordings within families, then families equally.
On answerable slots, `primary_recall` counts any primary, `mrr` uses its
first reciprocal rank and `group_coverage` includes each independent ID.
Missing slots and provider failures score zero. Paraphrase agreement compares
candidate sets, counting incomplete pairs only in the planned denominator.
Control counts separate empty lists, spurious matches, failures and missing
slots. Related candidates for an insufficient report do not imply that a
classifier should recommend them.

`expansion` reports correct IDs added and displaced versus hybrid, plus
separate fractions of required groups gained and lost on comparable slots.
Swapping two acceptable primaries does not change group coverage. Check both
directions before selecting the smallest pool and simplest ranking supported
by recall, latency and cost. Freeze that choice before comparing on held-out
cases. Simulated tests provide no benchmark evidence.

## Collect a direct baseline

Preview from the checkout with the local CWE 5.1 catalog installed:

```sh
uv run --offline cwe-mcp eval baseline --split development --repetitions 3
```

The default is one repetition on `development`. Reserve `held_out` for the
final comparison after tuning. The preview selects every currently approved,
clean family in the split. Each wording gets one slot per repetition (1–100).
Check case IDs, revisions, exclusions, slots, possible attempts including
retries, and total token limits under the request ceiling. No API key is
needed. Costs are `null` until you supply both prices.

Set these environment variables for a priced preview and keep them unchanged
for the approved run. Use a model snapshot when available. Confirm the rates
for the model and service tier on the pricing date. The CLI never fetches prices.

| Environment variable | Required for live collection |
| --- | --- |
| `CWE_MCP_BASELINE_MODEL` | OpenAI model ID with Responses API structured output support |
| `CWE_MCP_BASELINE_PRICING_DATE` | Date of the rates, `YYYY-MM-DD` |
| `CWE_MCP_BASELINE_INPUT_USD_PER_MILLION` | Uncached input price in USD per million tokens |
| `CWE_MCP_BASELINE_OUTPUT_USD_PER_MILLION` | Output price in USD per million tokens, including reasoning |
| `CWE_MCP_BASELINE_MAX_USD` | Positive spending estimate limit for this run |
| `CWE_MCP_BASELINE_MAX_REQUESTS` | Total attempts, including retries (1–30,000) |

Optional limits use the same `CWE_MCP_BASELINE_` prefix:

| Suffix | Default | Range |
| --- | ---: | ---: |
| `MAX_INPUT_TOKENS` per attempt | 4096 | 1–1,000,000 |
| `MAX_OUTPUT_TOKENS` per attempt | 2048 | 16–100,000 |
| `MAX_SECONDS` for collection | 300 | 1–86,400 |
| `TIMEOUT_SECONDS` per attempt | 30 | 1–600 |
| `RETRIES` per slot for transient errors | 0 | 0–2 |

`full_plan_usd` prices every possible attempt at both token limits before
caps. `estimated_ceiling_usd` applies the request and dollar limits. Before
each send the runner reserves the full input and output allowance at the
supplied rates. It stops if the next attempt would exceed either limit. It
replaces the reserve with reported usage when available and keeps the entire
reserve when usage is unknown, including on timeouts. There are no embeddings.

These are estimates, not a billing guarantee. The input check counts the
serialized request in bytes, including instructions and schema, plus 256 for
framing. OpenAI controls tokenization and billing. The runner sets the output
limit on the request and stops if reported usage exceeds either allowance.
A local timeout cannot guarantee cancellation at OpenAI.

**Get separate approval for the exact selection, model, repetitions, prices
and limits before using `--live`.** Set `OPENAI_API_KEY` through the environment.
Use only the reviewed synthetic dataset. Each request sends one description
and its optional context as JSON to OpenAI, with fixed instructions and an
output schema. No IDs from the answer key, review data, catalog entries,
tools, retrieval results or conversation history are supplied. The runner
sets `store` to false; the provider's data policies still apply.

For an approved three-repetition development run, use a new output path:

```sh
uv run cwe-mcp eval baseline --split development --repetitions 3 --live --output direct.json
uv run --offline cwe-mcp eval score direct.json
```

The JSON file holds the plan, structured predictions and per-attempt outcome,
latency, usage and estimated cost. Direct answers keep their original ranks,
including unknown IDs. `collection` records limits, prices, totals and the stop
reason. `complete` means every slot was attempted, including failures. A limit
or permanent provider error stops collection, saves a partial run and exits
nonzero. Scoring keeps unattempted slots as missing. A new invocation starts
a new budget and does not resume an earlier run.

## Collect a matched grounded run

Preview `uv run --offline cwe-mcp eval grounded --split development --repetitions 3`.
Both collectors use `CWE_MCP_BASELINE_` for reasoning, independently of the
interactive classifier. Keep the same model snapshot, output limit, split,
revisions and repetitions. The input allowance defaults to 32,768 for grounded
requests to accommodate catalog evidence, versus 4,096 for direct requests.
An explicit `MAX_INPUT_TOKENS` overrides either default. The runner never
truncates candidates to fit.

The top-level preview prices reasoning only. Check `embedding.full_plan_usd`
and the separate [embedding budget](#compare-retrieval-methods) too.
The embedding session spans the run, so either `MAX_SECONDS` can stop it.
Live collection requires a verified hybrid index and separate approval for
both budgets. It sends the combined report for embedding when needed, then
the report and up to ten candidates to OpenAI for reasoning, just like
[`classify`](../ABOUT.md#classify-a-report). An empty search skips reasoning.

After scoring the direct baseline, set accuracy and recall targets before
comparing results. For an approved matched run:

```sh
uv run cwe-mcp eval grounded --split development --repetitions 3 --live --output grounded.json
uv run --offline cwe-mcp eval score direct.json --compare grounded.json
```

`collection.estimated_usd` includes **both** stages. `collection.requests` counts
reasoning attempts. `collection.embedding` breaks out retrieval time, embedding
requests, reported tokens, estimated cost, settings and artifact checksums.
Each prediction records the candidate order, retrieval usage and reasoning
attempts. Inspect candidates to distinguish retrieval misses from reasoning
mistakes. Neither collector saves reports, explanations or justifications.
Assess explanation quality separately.

## Score saved runs

Use `cwe-mcp eval score RUN.json` with the same local catalog and dataset as
`eval check`. Add `--compare OTHER.json` to pair one direct run with one
grounded run in either order. Both commands accept `--dataset PATH`. They never
send data to a provider. Only use evaluation data. Keep credentials, prompts,
descriptions and user submissions out of these files and their metadata.

Save one JSON object per run. This format example uses a placeholder digest;
use the exact revision from `eval check` for each independently approved family.

```json
{
  "format_version": 1,
  "scoring_version": 1,
  "dataset_version": "v1",
  "catalog_version": "5.1",
  "method": "direct",
  "model": "fixture-model",
  "settings": {"temperature": 0},
  "prompt_version": "direct-v1",
  "retrieval_version": null,
  "split": "development",
  "families": [{"family_id": "004", "revision": "<64 hexadecimal digits>"}],
  "repetitions": 1,
  "predictions": [
    {"case_id": "004-a", "repetition": 1, "outcome": "abstained"}
  ]
}
```

Freeze `families` and `repetitions` (1–100) before collecting results. Each
family includes every wording, with repetitions numbered from 1. The scorer
checks the current review and revision, including the wording and context.
It rejects duplicate or unknown slots. Predictions may arrive out of order.
Pairs require the same family revisions, split, repetitions, model, answer
format and exact reasoning settings (a flat JSON object of scalar values).
`direct-v2` and `grounded-v1` use the same `explained-v1` answer format.
Older files without `answer_format` still score as `ids-v1`; collect a new
baseline to compare with `explained-v1`. Use a retrieval version and pre-reasoning `candidates` array for
`grounded` runs only. Omit candidates when retrieval itself failed.

For `answered`, record both `raw` proposals and `final` returned recommendations.
Each has the form `{"ranked":[12,34,56],"coexisting":[56]}`. Rank all IDs
together, primary first. The optional `coexisting` subset marks independent
secondary weaknesses; other secondary IDs are alternatives. Preserve the
original order and invalid IDs. Record rejected proposals under `raw` when
representable, with `validation_failure` and no `final`. Use `abstained`,
`provider_failure` or `retrieval_failure` without recommendations. An empty
search has `outcome: no_candidates` and `candidates: []`. It earns no
abstention credit. See the [synthetic prediction
fixtures](../tests/fixtures/predictions.json) for examples, not benchmark results.

### Reading the report

`clean` and `overlap` never share a denominator. Each reports planned slots and
outcomes, including `missing`. Quality rates average observations within a
family, then average families equally. Each metric lists contributing families,
observations and planned observations. `null` means unavailable. Missing records
and failures count as misses, never abstentions. Direct quality uses raw ranks
so filtering cannot promote a lower answer. Grounded quality uses final ranks.

| Metric | Rule |
| --- | --- |
| Top-1 and MRR | On answerable slots, accept any primary. Use the reciprocal of its first rank, zero if absent. |
| Recall at 3 and 5 | Fraction of required groups found among the first 3 or 5 distinct IDs. Primaries form one group; each independent weakness adds one. |
| Candidate recall | Same coverage across all grounded candidates before reasoning. An absent list on a missing slot or retrieval failure gives zero. |
| Coexisting recall | Fraction of required independent IDs explicitly marked coexisting, only where required. |
| Too broad or too specific | First choice appears in the respective reviewed list, over answerable slots. |
| Appropriate or unnecessary abstention | Explicit abstentions over insufficient-evidence or answerable slots respectively. |
| Repeat and paraphrase agreement | Compare primary ID or explicit abstention for every pair of repetitions per wording, and across wordings at the same repetition. Pairs with failures or missing records count only toward planned coverage. |
| Grounded wins, losses and ties | Compare top-1 correctness or expected abstention in each planned slot. Equal outcomes tie, including two misses. Report slot counts and family-weighted rates. |

Mapping validity uses individual ID occurrences across all roles, separately for
raw and final. Divide invalid IDs by IDs present, counting each invalid ID once:
missing from the catalog, excluded by policy, then outside the grounded candidate
set, in that order. A valid but incorrect choice is a quality error. The scorer
cannot assess a model's reasoning about conditional mapping notes.

Any invalid final grounded ID makes `integrity_passed` false. The command prints
the diagnostic report and exits nonzero. Without final grounded IDs this field
is `null`. Malformed or incompatible runs fail without a score report.

## Redistribution

[Dataset metadata](v1/dataset.json) applies to every row. The original synthetic
reports, paraphrases and draft judgments were created with Amp for this project
and are distributed under [Apache-2.0](../LICENSE). Never add user submissions.
The separately installed catalog remains subject to [MITRE's terms](../src/cwe_mcp/CWE-TERMS.txt).
