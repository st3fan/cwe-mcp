import json
import shutil
from collections import Counter
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cwe_mcp import cli
from cwe_mcp.catalog_xml import parse_catalog
from cwe_mcp.evaluation import Case, DatasetError, find_overlaps, load_dataset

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
    ]
    assert find_overlaps(cases, CATALOG) == {
        "060": {"061-a", "CWE-1:description"},
        "061": {"060-b", "CWE-1:observed:1"},
        "062": set(),
        "063": {"CWE-1:extended", "CWE-1:demonstrative:1"},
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
