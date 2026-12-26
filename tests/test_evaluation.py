import asyncio
import json
import shutil
from collections import Counter
from decimal import Decimal
from pathlib import Path

import httpx2
import numpy as np
import pytest
from typer.testing import CliRunner

from cwe_mcp import cli
from cwe_mcp.catalog_store import _publish
from cwe_mcp.catalog_xml import parse_catalog
from cwe_mcp.evaluation import Case, DatasetError, find_overlaps, load_dataset
from cwe_mcp.index import Corpus, publish
from cwe_mcp.retrieval_eval import Observation, expansion_changes
from cwe_mcp.search import Hit, Results

DATA = Path(__file__).parents[1] / "evaluations" / "v1"
CATALOG = parse_catalog(
    (Path(__file__).parent / "fixtures" / "catalog.xml").read_bytes()
)


def test_shipped_dataset() -> None:
    metadata, families = load_dataset(DATA)
    assert (metadata.version, metadata.catalog, metadata.license) == (
        "v1",
        "5.1",
        "Apache-2.0",
    )
    assert Counter(case.split for case, _ in families for _id in case.wordings) == {
        "development": 75,
        "held_out": 50,
    }
    categories = ("single", "cause", "alternatives", "coexisting", "insufficient")
    for split, expected in [
        ("development", (24, 12, 6, 6, 12)),
        ("held_out", (16, 8, 4, 4, 8)),
    ]:
        challenges = Counter(
            key.challenge for case, key in families if case.split == split
        )
        assert challenges == dict(zip(categories, expected, strict=True))
        assert {bool(case.context) for case, _ in families if case.split == split} == {
            True,
            False,
        }


def edit(path: Path, row: int, **changes: object) -> None:
    data = path.read_text()
    lines = data.splitlines() if path.suffix == ".jsonl" else [data]
    lines[row - 1] = json.dumps(json.loads(lines[row - 1]) | changes)
    path.write_text("\n".join(lines) + "\n")


@pytest.mark.parametrize(
    ("filename", "fields"),
    [
        ("dataset.json", {"provenance": "private submission"}),
        ("dataset.json", {"license": "unknown"}),
        ("batches/01.jsonl", {"family_id": "061"}),
        ("batches/01.jsonl", {"primary": [2]}),
        ("batches/01.jsonl", {"context": "Looks like CWE-2"}),
        ("batches/01.jsonl", {"paraphrase": None}),
        ("answers.jsonl", {"primary": [2, 2], "challenge": "alternatives"}),
        ("answers.jsonl", {"abstain": True}),
        ("answers.jsonl", {"coexisting": [2]}),
        ("answers.jsonl", {"challenge": "cause"}),
    ],
)
def test_rejects_invalid_batch(
    tmp_path: Path, filename: str, fields: dict[str, object]
) -> None:
    directory = shutil.copytree(DATA, tmp_path / "cases")
    edit(directory / filename, 1, **fields)
    with pytest.raises(DatasetError):
        load_dataset(directory)


def test_overlap_sources_and_eight_word_boundary() -> None:
    cases = [
        Case(
            family_id="060",
            description="A specific CASE: context!",
            paraphrase="prefix one two three four five six seven eight",
        ),
        Case(
            family_id="061",
            description="One, two three four FIVE six seven eight suffix",
            context="Observed",
        ),
        Case(family_id="062", description="one two three four five six seven nine"),
        Case(
            family_id="063",
            description="One two three",
            context="Start. if a b check End",
        ),
        Case(
            family_id="064",
            description="xyz",
            context="First xyz a specific case context one two",
        ),
        Case(family_id="065", description="A collection"),
    ]
    assert find_overlaps(cases, CATALOG) == {
        "060": {"061-a", "CWE-1:description", "CWE-1:index:3"},
        "061": {"060-b", "CWE-1:observed:1"},
        "062": set(),
        "063": {"CWE-1:extended", "CWE-1:demonstrative:1", "CWE-1:index:4"},
        "064": {"CWE-1:index:2", "CWE-1:index:row"},
        "065": {"CWE-4:index:2"},
    }


def test_overlap_across_wording_and_context_boundaries() -> None:
    cases = [
        Case(
            family_id="060",
            description="Different original wording",
            paraphrase="First xyz a specific",
            context="case context one two",
        ),
        Case(
            family_id="061",
            description="First xyz a specific case",
            context="context one two",
        ),
    ]
    assert find_overlaps(cases, CATALOG) == {
        "060": {"061-a", "CWE-1:index:row"},
        "061": {"060-b", "CWE-1:index:row"},
    }


@pytest.fixture
def dataset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Adapt only a disposable key to the miniature catalog's IDs and guidance.
    directory = shutil.copytree(DATA, tmp_path / "cases")
    path = directory / "answers.jsonl"
    rows = []
    for line in path.read_text().splitlines():
        row = json.loads(line)
        challenge = row["challenge"]
        row.update(
            primary=[] if row["abstain"] else [2],
            coexisting=[],
            too_broad=[],
            too_specific=[],
            mapping_notes={},
            review=None,
        )
        if challenge in ("coexisting", "alternatives"):
            row["coexisting" if challenge == "coexisting" else "primary"].append(1)
            row["mapping_notes"] = {"1": "The report supplies the required context."}
        rows.append(json.dumps(row))
    path.write_text("\n".join(rows) + "\n")
    monkeypatch.setattr(cli, "load_catalog", lambda _: CATALOG)
    return directory


def test_check_requires_eligible_mappings_and_conditional_notes(dataset: Path) -> None:
    args = ["eval", "check", "--dataset", str(dataset)]
    for fields, expected in [
        ({"primary": [999]}, "unknown weakness"),
        ({"primary": [3]}, "excluded mapping"),
        ({"primary": [1]}, "mapping notes"),
        ({"primary": [2], "too_specific": [4]}, "unknown weakness"),
    ]:
        edit(dataset / "answers.jsonl", 1, **fields)
        result = CliRunner().invoke(cli.app, args)
        assert result.exit_code == 1 and not result.stdout
        assert expected in result.stderr


def test_only_current_approved_clean_families_count(dataset: Path) -> None:
    def report() -> str:
        result = CliRunner().invoke(
            cli.app, ["eval", "check", "--dataset", str(dataset)]
        )
        assert result.exit_code == 0, result.output
        return result.stdout

    batch = dataset / "batches" / "01.jsonl"
    edit(batch, 2, description="Shared report!")
    edit(dataset / "batches" / "07.jsonl", 1, paraphrase="shared report")
    initial = json.loads(report())["families"]
    assert initial["001"]["status"] == "unreviewed"
    for number in range(1, 6):
        review = {
            "reviewer": "Test fixture",
            "decision": "disputed" if number == 3 else "approved",
            "revision": initial[f"{number:03}"]["revision"],
        }
        edit(dataset / "answers.jsonl", number, review=review)
    edit(batch, 1, paraphrase="The report now contains different facts.")
    edit(dataset / "answers.jsonl", 5, rationale="Changed justification.")
    result = json.loads(report())
    families = result["families"]
    assert families["001"]["status"] == families["005"]["status"] == "stale"
    assert families["002"]["overlaps"] == ["061-b"]
    assert families["061"]["overlaps"] == ["002-a"]
    assert families["003"]["status"] == "disputed"
    assert [key for key, row in families.items() if row["eligible"]] == ["004"]
    assert result["counts"]["development"]["single"]["eligible"] == 1
    assert result["counts"]["development"]["total"]["excluded"] == 59
    assert result["counts"]["held_out"]["total"]["eligible"] == 0


@pytest.fixture
def runs(dataset: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    # In this disposable catalog, 1 requires notes, 2 and 7 are eligible, 3 is excluded.
    monkeypatch.setitem(
        CATALOG.entries, 7, CATALOG.entries[2].model_copy(update={"id": 7})
    )
    answers = dataset / "answers.jsonl"
    edit(answers, 1, too_broad=[3], too_specific=[7])
    # Both primary alternatives still need independent ID 1.
    edit(answers, 7, primary=[2, 7])
    edit(dataset / "batches" / "01.jsonl", 2, context="Observed.")
    # This insufficient report must not match any miniature BM25 row.
    edit(dataset / "batches" / "01.jsonl", 3, description="Intermittent flickering.")
    check = CliRunner().invoke(cli.app, ["eval", "check", "--dataset", str(dataset)])
    assert check.exit_code == 0, check.output
    families = json.loads(check.stdout)["families"]
    plan = []
    for fid in ("001", "002", "003", "007"):
        revision = families[fid]["revision"]
        edit(
            answers,
            int(fid),
            review={
                "reviewer": "Test fixture",
                "decision": "approved",
                "revision": revision,
            },
        )
        plan.append({"family_id": fid, "revision": revision})
    predictions = json.loads(
        (Path(__file__).parent / "fixtures" / "predictions.json").read_bytes()
    )
    for method in ("direct", "grounded"):
        run = {
            "format_version": 1,
            "scoring_version": 1,
            "dataset_version": "v1",
            "catalog_version": "5.1",
            "method": method,
            "model": "fixture",
            "settings": {"temperature": 0},
            "split": "development",
            "repetitions": 2,
            "families": plan if method == "direct" else plan[::-1],
            "prompt_version": method + "-v1",
            "retrieval_version": None if method == "direct" else "fixture-v1",
            "predictions": predictions[method],
        }
        (dataset / f"{method}.json").write_text(json.dumps(run))
    return dataset / "direct.json", dataset / "grounded.json"


def score_args(run: Path, compare: Path | None = None) -> list[str]:
    args = ["eval", "score", str(run), "--dataset", str(run.parent)]
    if compare:
        args.extend(["--compare", str(compare)])
    return args


def test_paired_saved_runs(runs: tuple[Path, Path]) -> None:
    result = CliRunner().invoke(cli.app, score_args(*runs))
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["integrity_passed"]
    clean = report["clean"]
    baseline = clean["direct"]["metrics"]
    # 001 has four misses, including an invalid leading ID. 007 has two hits.
    assert baseline["top_1"] == {
        "value": 0.5,
        "families": 2,
        "observations": 6,
        "planned": 6,
    }
    assert baseline["mrr"]["value"] == 0.625  # mean of (1/2 + 1/4 + 1/4 + 0)/4 and 1
    assert baseline["recall_at_3"]["value"] == 0.625
    assert baseline["recall_at_5"]["value"] == 0.75
    assert baseline["coexisting_recall"]["value"] == 0.5
    assert baseline["candidate_recall"]["value"] is None
    for name in ("unnecessary_abstention", "too_broad", "too_specific"):
        assert baseline[name]["value"] == 0.125
    assert baseline["appropriate_abstention"]["value"] == 0.5
    assert (
        baseline["repeat_agreement"]["value"]
        == baseline["paraphrase_agreement"]["value"]
        == 0
    )
    service = clean["grounded"]
    assert service["outcomes"] == {
        "answered": 4,
        "missing": 1,
        "abstained": 1,
        "no_candidates": 0,
        "provider_failure": 1,
        "validation_failure": 1,
        "retrieval_failure": 0,
    }
    metrics = service["metrics"]
    assert metrics["appropriate_abstention"]["value"] == 0.5
    assert metrics["top_1"]["value"] == 0.625
    assert metrics["candidate_recall"]["value"] == 0.75
    assert metrics["recall_at_5"]["value"] == 0.5
    assert metrics["repeat_agreement"] == {
        "value": 1,
        "observations": 1,
        "planned": 4,
        "families": 1,
    }
    assert metrics["paraphrase_agreement"] == {
        "value": 1,
        "observations": 1,
        "planned": 2,
        "families": 1,
    }
    assert service["mapping_validity"]["raw"] == {
        "ids": 8,
        "invalid": 3,
        "missing": 1,
        "excluded": 1,
        "outside_candidates": 1,
        "invalid_rate": 3 / 8,
    }
    assert service["mapping_validity"]["final"]["invalid_rate"] == 0
    paired = clean["grounded_vs_direct"]
    assert paired["slots"] == {"wins": 4, "losses": 2, "ties": 2}
    assert paired["rates"]["wins"]["value"] == pytest.approx(5 / 12)
    overlap = report["overlap"]
    assert overlap["case_ids"] == ["002-a"]
    assert overlap["grounded_vs_direct"]["slots"] == {"wins": 1, "losses": 0, "ties": 1}
    assert overlap["direct"]["mapping_validity"]["raw"]["invalid_rate"] is None
    assert overlap["grounded"]["outcomes"]["retrieval_failure"] == 1


def test_retrieval_miss_and_no_proposals(runs: tuple[Path, Path]) -> None:
    _, path = runs
    edit(
        path,
        1,
        predictions=[
            {
                "case_id": "001-a",
                "repetition": i,
                "outcome": "abstained",
                "candidates": [7],
            }
            for i in (1, 2)
        ],
    )
    result = CliRunner().invoke(cli.app, score_args(path))
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["integrity_passed"] is None
    service = report["clean"]["grounded"]
    assert service["mapping_validity"]["final"]["invalid_rate"] is None
    assert service["metrics"]["candidate_recall"]["value"] == 0
    assert service["metrics"]["repeat_agreement"]["value"] == 1
    assert service["metrics"]["paraphrase_agreement"]["value"] is None
    assert service["metrics"]["unnecessary_abstention"]["value"] == 0.25


def test_invalid_final_secondary_fails_with_report(runs: tuple[Path, Path]) -> None:
    _, path = runs
    run = json.loads(path.read_text())
    run["predictions"][0]["final"] = {"ranked": [7, 1], "coexisting": [1]}
    path.write_text(json.dumps(run))
    result = CliRunner().invoke(cli.app, score_args(path))
    assert result.exit_code == 1 and "Invalid final" in result.stderr
    report = json.loads(result.stdout)
    assert not report["integrity_passed"]
    assert (
        report["clean"]["grounded"]["mapping_validity"]["final"]["invalid_rate"]
        == 1 / 5
    )


@pytest.mark.parametrize(
    "change",
    [
        {"model": "other"},
        {"settings": {"temperature": 1}},
        {"split": "held_out"},
        {"repetitions": 3},
        {"catalog_version": "latest"},
        {"scoring_version": 2},
        {"method": "direct"},
        {"families": [{"family_id": "001", "revision": "0" * 64}]},
    ],
)
def test_incompatible_runs(runs: tuple[Path, Path], change: dict[str, object]) -> None:
    edit(runs[1], 1, **change)
    result = CliRunner().invoke(cli.app, score_args(*runs))
    assert result.exit_code == 1 and not result.stdout


@pytest.mark.parametrize(
    "change",
    [
        "duplicate",
        "unknown",
        "repetition",
        "unreviewed",
        "stale",
        "revision",
        "abstention",
    ],
)
def test_rejects_inconsistent_run(runs: tuple[Path, Path], change: str) -> None:
    path, _ = runs
    run = json.loads(path.read_text())
    prediction = run["predictions"][0]
    match change:
        case "duplicate":
            run["predictions"].append(prediction)
        case "unknown":
            prediction["case_id"] = "007-b"
        case "repetition":
            prediction["repetition"] = 3
        case "unreviewed":
            edit(path.parent / "answers.jsonl", 1, review=None)
        case "stale":
            edit(path.parent / "batches" / "01.jsonl", 1, context="Changed facts.")
        case "revision":
            run["families"][0]["revision"] = "0" * 64
        case "abstention":
            run["predictions"][5]["outcome"] = "abstained"
    path.write_text(json.dumps(run))
    result = CliRunner().invoke(cli.app, score_args(path))
    assert result.exit_code == 1 and not result.stdout


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> list[httpx2.Request]:
    requests: list[httpx2.Request] = []

    async def respond(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx2.Response(503, json={"error": {"message": "private error"}})
        choices = [
            {
                "id": number,
                "role": role,
                "explanation": "Private explanation",
                "review_justification": None,
            }
            for number, role in [
                (999, "primary"),
                (2, "alternative"),
                (1, "coexisting"),
            ]
        ]
        outputs = [
            json.dumps({"ranked": choices, "missing_evidence": None}),
            json.dumps({"ranked": [], "missing_evidence": "Private question"}),
            "private invalid response",
            json.dumps(
                {
                    "ranked": [dict(choices[1], role="primary")],
                    "missing_evidence": "Private question",
                }
            ),
        ]
        return httpx2.Response(
            200,
            json={
                "id": "resp_test",
                "object": "response",
                "created_at": 1234567890,
                "model": "gpt-5.4",
                "status": "completed",
                "output": [
                    {
                        "id": "msg_test",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [
                            {
                                "type": "output_text",
                                "text": outputs[len(requests) - 2],
                                "annotations": [],
                            }
                        ],
                    }
                ],
                "usage": {
                    "input_tokens": 123,
                    "output_tokens": 21,
                    "total_tokens": 144,
                },
            },
        )

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    monkeypatch.setenv("OPENAI_API_KEY", "fake-test-credential")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://invalid.example")
    for name, value in {
        "MODEL": "gpt-5.4",
        "PRICING_DATE": "2026-01-01",
        "INPUT_USD_PER_MILLION": "1",
        "OUTPUT_USD_PER_MILLION": "3",
        "MAX_REQUESTS": "5",
        "MAX_USD": "0.05",
        "RETRIES": "1",
        "MAX_INPUT_TOKENS": "4096",
        "MAX_OUTPUT_TOKENS": "2048",
    }.items():
        monkeypatch.setenv(f"CWE_MCP_BASELINE_{name}", value)
    return requests


def test_baseline_preview_and_live_gates(
    runs: tuple[Path, Path],
    provider: list[httpx2.Request],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory = runs[0].parent
    args = ["eval", "baseline", "--dataset", str(directory), "--repetitions", "2"]
    runner = CliRunner()
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    preview = json.loads(result.stdout)
    assert preview["case_ids"] == ["001-a", "001-b", "003-a", "007-a"]
    assert preview["excluded"] == 57
    assert preview["slots"] == 8 and preview["attempts_with_retries"] == 16
    assert preview["request_ceiling"] == 5
    assert preview["max_input_tokens_total"] == 20480
    assert Decimal(preview["full_plan_usd"]) == Decimal("0.16384")
    assert Decimal(preview["estimated_ceiling_usd"]) == Decimal("0.05")
    assert "fake-test-credential" not in result.output
    output = directory / "new.json"
    live = [*args, "--live", "--output", str(output)]
    existing = runs[0].read_bytes()
    assert runner.invoke(cli.app, [*live[:-1], str(runs[0])]).exit_code == 1
    assert runs[0].read_bytes() == existing
    assert runner.invoke(cli.app, [*live, "--split", "held_out"]).exit_code == 1
    with monkeypatch.context() as context:
        context.setenv("CWE_MCP_BASELINE_MAX_USD", "0.010239")
        assert "one bounded request" in runner.invoke(cli.app, live).stderr
    monkeypatch.delenv("CWE_MCP_BASELINE_MAX_REQUESTS")
    assert "max requests" in runner.invoke(cli.app, live).stderr
    monkeypatch.setenv("CWE_MCP_BASELINE_MAX_REQUESTS", "5")
    monkeypatch.delenv("OPENAI_API_KEY")
    assert "OPENAI_API_KEY" in runner.invoke(cli.app, live).stderr
    monkeypatch.delenv("CWE_MCP_BASELINE_MODEL")
    assert "model" in runner.invoke(cli.app, live).stderr
    assert runner.invoke(cli.app, args).exit_code == 0
    assert not provider and not output.exists()


def test_retrieval_empty_preview(
    dataset: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _publish(dataset, CATALOG)
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(dataset))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    args = ["eval", "retrieval", "--dataset", str(dataset)]
    preview = json.loads(CliRunner().invoke(cli.app, args).stdout)
    assert preview["slots"] == preview["batches"] == 0 and preview["excluded"] == 60
    assert "No reviewed" in CliRunner().invoke(cli.app, [*args, "--live"]).stderr
    args[1] = "grounded"
    plan = json.loads(CliRunner().invoke(cli.app, args).stdout)
    assert plan["slots"] == plan["embedding"]["batches"] == 0
    assert "No reviewed" in CliRunner().invoke(cli.app, [*args, "--live"]).stderr


@pytest.mark.parametrize("failure", [False, True])
def test_retrieval_comparison(
    runs: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, failure: bool
) -> None:
    directory = runs[0].parent
    _publish(directory, CATALOG)
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(directory))
    monkeypatch.setenv("CWE_MCP_INDEX_DIR", str(directory / "hybrid"))
    monkeypatch.setenv("OPENAI_API_KEY", "private-credential")
    for name, value in {
        "PRICING_DATE": "2026-12-26",
        "USD_PER_MILLION": "1",
        "MAX_USD": "0.01",
    }.items():
        monkeypatch.setenv(f"CWE_MCP_EMBEDDING_{name}", value)
    calls: list[str] = []

    async def respond(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        assert request.url.path == "/v1/embeddings"
        (text,) = json.loads(request.content)["input"]
        calls.append(text)
        if failure and len(calls) in (2, 5):
            return httpx2.Response(503, text="private failure")
        # First wording and paraphrase: rank ID 2 first. Coexisting case:
        # rank ID 1 first, then ID 2. Last two controls have no qualifying hits.
        pair = [(0, 1), (0, 1), (1, 0), (0.8, 0.6), (0, 0), (0, 0)][len(calls) - 1]
        vector = [*pair, int(len(calls) > 4), *([0] * 1533)]
        return httpx2.Response(
            200,
            json={
                "object": "list",
                "model": "text-embedding-3-small",
                "usage": {"prompt_tokens": 1, "total_tokens": 1},
                "data": [{"index": 0, "object": "embedding", "embedding": vector}],
            },
        )

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    args = ["eval", "retrieval", "--dataset", str(directory)]
    runner = CliRunner()
    preview = json.loads(runner.invoke(cli.app, args).stdout)
    assert preview["case_ids"] == ["001-a", "001-b", "003-a", "007-a"]
    assert not calls and preview["batches"] == 6
    publish(
        Corpus.read(directory / "5.1"),
        directory / "hybrid",
        np.eye(7, 1536, dtype=np.float32),
    )
    result = runner.invoke(cli.app, [*args, "--live"])
    assert result.exit_code == int(failure), result.exception
    report = json.loads(result.stdout)
    assert "private" not in result.output and all(
        text not in result.output for text in calls
    )
    assert report["shared_embedding"]["requests"] == len(calls) == 6
    assert report["complete"] != failure
    for method in ("keyword", "semantic", "hybrid", "expanded"):
        row = report["results"][method]
        assert list(row["at"]) == ["5", "10", "20"]
        assert row["standalone_estimated_usd"] == (
            "0" if method == "keyword" else report["shared_embedding"]["estimated_usd"]
        )
        assert row["at"]["5"]["outcomes"]["provider_failure"] == (
            2 if failure and method != "keyword" else 0
        )
    metrics = report["results"]["semantic"]["at"]["10"]
    assert metrics["primary_recall"]["value"] == (0.75 if failure else 1.0)
    assert metrics["group_coverage"]["value"] == (0.75 if failure else 1.0)
    assert metrics["mrr"]["value"] == (0.5 if failure else 0.75)
    assert metrics["paraphrase_agreement"]["value"] == (None if failure else 1.0)
    assert metrics["controls"]["insufficient"]["spurious"] == 1
    assert metrics["controls"]["unrelated"]["empty"] == int(not failure)
    assert metrics["controls"]["meaningless"]["empty"] == 1

    # Stop before the second wording, or after its 503 but before its retry.
    calls.clear()
    limit = 2 if failure else 1
    monkeypatch.setenv("CWE_MCP_EMBEDDING_RETRIES", "1")
    monkeypatch.setenv("CWE_MCP_EMBEDDING_MAX_REQUESTS", str(limit))
    partial = runner.invoke(cli.app, [*args, "--live"])
    assert partial.exit_code == 1 and len(calls) == limit
    results = json.loads(partial.stdout)["results"]
    for method in ("semantic", "hybrid", "expanded"):
        scores = results[method]["at"]["20"]
        assert scores["outcomes"]["missing"] == 6 - limit
        assert scores["outcomes"]["provider_failure"] == int(failure)
        assert scores["primary_recall"]["value"] == 0.25
        second = results[method]["cases"]["001-b"]
        assert (second["latency_ms"] is not None) == failure


def test_expansion_counts_displaced_groups_even_when_net_coverage_ties(
    runs: tuple[Path, Path],
) -> None:
    key = load_dataset(runs[0].parent)[1][6][1]

    def observation(ids: list[int]) -> Observation:
        hits = [
            Hit(
                id=i,
                name="fixture",
                kind="weakness",
                status="Stable",
                eligibility="eligible",
                url="fixture",
                rank=r,
                sources=["keyword"],
                channel_ranks={"keyword": r},
                traversal=[],
                mapping=CATALOG.entries[2].mapping,
            )
            for r, i in enumerate(ids, 1)
        ]
        return Observation(Results(version="5.1", truncated=False, hits=hits), 1)

    before = {"007-a": observation([8, 9, 10, 11, 2, 1])}
    after = {"007-a": observation([8, 9, 10, 11, 1, 7])}
    at5 = expansion_changes({"007-a": key}, before, after, 5)
    assert at5["changes"] == {"007-a": {"added": [1], "displaced": [2]}}
    assert (
        at5["group_gains"]
        == at5["group_losses"]
        == {"value": 0.5, "planned": 1, "observations": 1, "families": 1}
    )
    at10 = expansion_changes({"007-a": key}, before, after, 10)
    assert (
        at10["group_gains"]
        == at10["group_losses"]
        == {"value": 0, "planned": 1, "observations": 1, "families": 1}
    )


def collect_args(path: Path) -> list[str]:
    return [
        "eval",
        "baseline",
        "--dataset",
        str(path.parent),
        "--live",
        "--output",
        str(path),
    ]


def test_matched_collection(
    runs: tuple[Path, Path],
    provider: list[httpx2.Request],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory = runs[0].parent
    _publish(directory, CATALOG)
    monkeypatch.setenv("CWE_MCP_CATALOG_DIR", str(directory))
    monkeypatch.setenv("CWE_MCP_INDEX_DIR", str(directory / "hybrid"))
    monkeypatch.delenv("CWE_MCP_BASELINE_MAX_INPUT_TOKENS")
    monkeypatch.setenv("CWE_MCP_BASELINE_MAX_USD", "0.20")
    monkeypatch.setenv("CWE_MCP_EMBEDDING_PRICING_DATE", "2026-12-26")
    monkeypatch.setenv("CWE_MCP_EMBEDDING_USD_PER_MILLION", "1")
    monkeypatch.setenv("CWE_MCP_EMBEDDING_MAX_USD", "0.01")
    runner = CliRunner()
    direct = directory / "new-direct.json"
    grounded = directory / "new-grounded.json"
    args = ["eval", "grounded", "--dataset", str(directory)]
    preview = json.loads(runner.invoke(cli.app, [*args, "--repetitions", "2"]).stdout)
    assert preview["slots"] == preview["embedding"]["batches"] == 8 and not provider
    assert preview["settings"]["max_input_tokens"] == 32768
    assert runner.invoke(cli.app, collect_args(direct)).exit_code == 0
    schema = json.loads(provider[0].content)["text"]["format"]
    provider.clear()
    publish(
        Corpus.read(directory / "5.1"),
        directory / "hybrid",
        np.eye(7, 1536, dtype=np.float32),
    )
    respond = httpx2.AsyncHTTPTransport.handle_async_request
    embedded: list[httpx2.Request] = []

    async def simulate(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        if request.url.path == "/v1/embeddings":
            embedded.append(request)
            if len(embedded) == 4:
                return httpx2.Response(503, text="Private failure")
            vector = [0.0] * 1536
            vector[10 if len(embedded) == 3 else 1] = 1.0
            return httpx2.Response(
                200,
                json={
                    "object": "list",
                    "model": "text-embedding-3-small",
                    "data": [{"object": "embedding", "index": 0, "embedding": vector}],
                    "usage": {"prompt_tokens": 3, "total_tokens": 3},
                },
            )
        response = await respond(transport, request)
        if len(provider) == 3:
            data = response.json()
            data["output"][0]["content"][0]["text"] = json.dumps(
                {
                    "ranked": [
                        {
                            "id": 2,
                            "role": "primary",
                            "explanation": "Private reason",
                            "review_justification": None,
                        }
                    ],
                    "missing_evidence": None,
                }
            )
            return httpx2.Response(200, json=data)
        return response

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", simulate)
    run = runner.invoke(cli.app, [*args, "--live", "--output", str(grounded)])
    assert run.exit_code == 0, (run.exception, run.output)
    assert json.loads(provider[0].content)["text"]["format"] == schema
    saved = json.loads(grounded.read_bytes())
    assert (
        saved["method"] == "grounded"
        and saved["collection"]["embedding"]["tokens"] == 9
    )
    # Both failed requests retain their full reservation, not just known usage.
    failed_bytes = len(json.loads(embedded[-1].content)["input"][0].encode())
    expected = (32768 + 3 * 2048) + 2 * (123 + 3 * 21) + 9 + failed_bytes
    assert Decimal(saved["collection"]["estimated_usd"]) == Decimal(expected) / 1000000
    assert "Private" not in run.output + grounded.read_text()
    assert [p["outcome"] for p in saved["predictions"]] == [
        "validation_failure",
        "answered",
        "no_candidates",
        "retrieval_failure",
    ]
    assert len(provider) == 3 and len(embedded) == 4
    assert saved["predictions"][0]["raw"]["ranked"][0] == 999
    assert saved["predictions"][0]["final"] is None
    assert saved["predictions"][1]["final"]["ranked"] == [2]
    assert saved["predictions"][2]["candidates"] == []
    assert saved["predictions"][3]["candidates"] is None
    scored = runner.invoke(cli.app, score_args(direct, grounded))
    assert scored.exit_code == 0, scored.output
    report = json.loads(scored.stdout)
    assert (
        report["integrity_passed"]
        and report["clean"]["grounded"]["metrics"]["appropriate_abstention"]["value"]
        == 0
    )
    assert report["clean"]["grounded"]["outcomes"]["no_candidates"] == 1
    edit(direct, 1, answer_format="ids-v1", prompt_version="direct-v1")
    assert runner.invoke(cli.app, score_args(direct, grounded)).exit_code == 1
    saved["predictions"][2]["outcome"] = "abstained"
    grounded.write_text(json.dumps(saved))
    assert runner.invoke(cli.app, score_args(grounded)).exit_code == 1

    monkeypatch.setenv("CWE_MCP_EMBEDDING_MAX_REQUESTS", "1")
    embedded.clear()
    provider.clear()
    partial = directory / "partial-grounded.json"
    stopped = runner.invoke(cli.app, [*args, "--live", "--output", str(partial)])
    assert stopped.exit_code == 1 and len(embedded) == 1
    assert json.loads(stopped.stdout)["stop_reason"] == "embedding_limit"
    scores = json.loads(runner.invoke(cli.app, score_args(partial)).stdout)
    assert scores["clean"]["grounded"]["outcomes"]["missing"] == 3


def test_direct_baseline_round_trip(
    runs: tuple[Path, Path],
    provider: list[httpx2.Request],
    caplog: pytest.LogCaptureFixture,
) -> None:
    directory = runs[0].parent
    path = directory / "collected.json"
    result = CliRunner().invoke(cli.app, collect_args(path))
    assert result.exit_code == 0, result.output
    run = json.loads(path.read_text())
    assert run["collection"] == json.loads(result.stdout)
    assert run["collection"]["requests"] == len(provider) == 5
    assert Decimal(run["collection"]["estimated_usd"]) == Decimal("0.010984")
    assert run["collection"]["pricing_date"] == "2026-01-01"
    predictions = run["predictions"]
    assert [p["outcome"] for p in predictions] == [
        "answered",
        "abstained",
        "validation_failure",
        "validation_failure",
    ]
    assert (
        predictions[0]["raw"]
        == predictions[0]["final"]
        == {"ranked": [999, 2, 1], "coexisting": [1]}
    )
    failed, success = predictions[0]["attempts"]
    assert failed["outcome"] == "provider_failure" and failed["input_tokens"] is None
    assert (success["input_tokens"], success["output_tokens"]) == (123, 21)
    assert success["latency_ms"] >= 0
    case, answer = load_dataset(directory)[1][0]
    for request, text in zip(
        provider[:3], [case.description, case.description, case.paraphrase], strict=True
    ):
        assert str(request.url) == "https://api.openai.com/v1/responses"
        body = json.loads(request.content)
        assert body["store"] is False and body["max_output_tokens"] == 2048
        assert not body.get("tools") and body["text"]["format"]["strict"]
        assert answer.rationale not in request.content.decode()
        assert "001-a" not in request.content.decode()
        assert len(body["input"]) == 1
        assert json.loads(body["input"][0]["content"]) == {
            "description": text,
            "context": case.context,
        }
    for private in [
        case.description,
        answer.rationale,
        "Private explanation",
        "Private question",
        "private error",
        "private invalid response",
        "fake-test-credential",
        "Classify the reported",
    ]:
        assert private not in result.output + path.read_text() + caplog.text
    scored = CliRunner().invoke(cli.app, score_args(path))
    assert scored.exit_code == 0, scored.output
    assert (
        json.loads(scored.stdout)["clean"]["direct"]["mapping_validity"]["raw"][
            "invalid"
        ]
        == 1
    )


@pytest.mark.parametrize(
    ("setting", "value", "reason", "sent"),
    [
        ("MAX_USD", "0.01024", "budget", 1),
        ("MAX_REQUESTS", "1", "requests", 1),
        ("MAX_INPUT_TOKENS", "100", "tokens", 0),
    ],
)
def test_partial_baseline(
    runs: tuple[Path, Path],
    provider: list[httpx2.Request],
    monkeypatch: pytest.MonkeyPatch,
    setting: str,
    value: str,
    reason: str,
    sent: int,
) -> None:
    monkeypatch.setenv(f"CWE_MCP_BASELINE_{setting}", value)
    path = runs[0].parent / "partial.json"
    result = CliRunner().invoke(cli.app, collect_args(path))
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["stop_reason"] == reason
    assert len(provider) == sent
    scored = CliRunner().invoke(cli.app, score_args(path))
    assert scored.exit_code == 0, scored.output
    outcomes = json.loads(scored.stdout)["clean"]["direct"]["outcomes"]
    assert outcomes["provider_failure"] == sent and outcomes["missing"] == 4 - sent


@pytest.mark.parametrize("status", [401, 200, None])
def test_baseline_stops_on_provider_error_or_deadline(
    runs: tuple[Path, Path],
    provider: list[httpx2.Request],
    monkeypatch: pytest.MonkeyPatch,
    status: int | None,
) -> None:
    async def respond(
        transport: httpx2.AsyncHTTPTransport, request: httpx2.Request
    ) -> httpx2.Response:
        provider.append(request)
        if status is None:
            await asyncio.sleep(3)
            pytest.fail("Request outlived the run deadline")
        if status == 200:
            return httpx2.Response(status, json={"status": "completed", "output": None})
        return httpx2.Response(status, json={"error": {"message": "private error"}})

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    monkeypatch.setenv("CWE_MCP_BASELINE_MAX_SECONDS", "1")
    path = runs[0].parent / "stopped.json"
    result = CliRunner().invoke(cli.app, collect_args(path))
    assert result.exit_code == 1 and len(provider) == 1, result.output
    assert "private error" not in result.output + path.read_text()
    assert Decimal(json.loads(result.stdout)["estimated_usd"]) == Decimal("0.01024")
    assert json.loads(result.stdout)["stop_reason"] == (
        "duration" if status is None else "provider_error"
    )
    assert (
        json.loads(path.read_text())["predictions"][0]["outcome"] == "provider_failure"
    )
