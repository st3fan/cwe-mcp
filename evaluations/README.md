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

The checker compares each wording and context across splits and against weakness
descriptions, extended descriptions, observed examples and demonstrative examples.
It normalizes Unicode and case, ignores punctuation, and flags identical fields
or eight consecutive matching words. Sources identify the other input or the
catalog entry, field and one-based example number. This screen can miss semantic
duplicates. Repeat it against the actual indexed text before the final comparison.

`counts` groups families by split and challenge. `overlap` counts flagged
families independently of review status. Only current approvals with no matches
are `eligible` for the clean set. A match excludes the entire family on each
side, even after approval. Count each excluded family once. Missing or malformed
files and invalid mappings fail the check; zero eligible families is valid.

## Redistribution

[Dataset metadata](v1/dataset.json) applies to every row. The original synthetic
reports, paraphrases and draft judgments were created with Amp for this project
and are distributed under [Apache-2.0](../LICENSE). Never add user submissions.
The separately installed catalog remains subject to [MITRE's terms](../src/cwe_mcp/CWE-TERMS.txt).
