from pathlib import Path

import pytest
from pydantic import ValidationError

from cwe_mcp.catalog_xml import parse_catalog
from cwe_mcp.classification import (
    Abstention,
    Answer,
    Choice,
    ClassificationError,
    Proposal,
    Report,
)

CATALOG = parse_catalog((Path(__file__).parent / "fixtures/catalog.xml").read_bytes())
PRIMARY = Choice(
    id=2,
    role="primary",
    explanation="The reported behavior supports the parent only.",
    review_justification=None,
)
SECONDARY = Choice(
    id=1,
    role="alternative",
    explanation="A more specific mechanism could explain the same effect.",
    review_justification="The report specifies the required context.",
)


def test_report_limits_the_joined_utf8_input() -> None:
    report = Report(description="é" * 2047, context="x")
    assert len(report.query.encode()) == 4096 and report.query.endswith("\nx")
    for invalid in [
        {"description": "é" * 2047, "context": "xx"},
        {"description": "  "},
        {"description": 1},
        {"description": "private", "context": "\0"},
        {"description": "private", "model": "unexpected"},
    ]:
        with pytest.raises(ValidationError) as error:
            Report.model_validate(invalid)
        assert "private" not in str(error.value)


@pytest.mark.parametrize("role", ["alternative", "coexisting"])
def test_validated_roles_and_local_references(role: str) -> None:
    proposal = Proposal(
        ranked=[PRIMARY, SECONDARY.model_copy(update={"role": role})],
        missing_evidence=None,
    )
    answer = proposal.validate_mapping(CATALOG, (1, 2))
    assert isinstance(answer, Answer) and answer.catalog_version == "5.1"
    assert [(r.id, r.name, r.role) for r in answer.ranked] == [
        (2, "Second", "primary"),
        (1, "First", role),
    ]
    assert answer.ranked[1].url == "https://cwe.mitre.org/data/definitions/1.html"
    assert answer.ranked[1].review_justification == SECONDARY.review_justification


def test_abstention_requires_missing_evidence_and_no_recommendations() -> None:
    proposal = Proposal(ranked=[], missing_evidence="What caused the observed impact?")
    assert isinstance(proposal.validate_mapping(CATALOG, (1, 2)), Abstention)
    for invalid in [None, " ", "Try CWE‑999", "See https://invalid.example"]:
        with pytest.raises(ClassificationError):
            Proposal(ranked=[], missing_evidence=invalid).validate_mapping(
                CATALOG, (1, 2)
            )
    with pytest.raises(ClassificationError):
        Proposal(ranked=[PRIMARY], missing_evidence="More details?").validate_mapping(
            CATALOG, (1, 2)
        )


@pytest.mark.parametrize(
    "change",
    [
        {"id": 999},
        {"id": 2},
        {"id": 3},
        {"id": 4},
        {"id": 5},
        {"role": "primary"},
        {"review_justification": None},
        {"review_justification": " "},
        {"explanation": "Consider CWE-123 instead"},
        {"explanation": ""},
    ],
)
def test_invalid_secondary_rejects_whole_answer(change: dict[str, object]) -> None:
    proposal = Proposal(
        ranked=[PRIMARY, SECONDARY.model_copy(update=change)], missing_evidence=None
    )
    with pytest.raises(ClassificationError, match="invalid_output"):
        proposal.validate_mapping(CATALOG, (1, 2, 3, 4, 5, 999))


def test_membership_and_lifecycle_checked_even_on_primary() -> None:
    proposal = Proposal(ranked=[PRIMARY, SECONDARY], missing_evidence=None)
    with pytest.raises(ClassificationError):
        proposal.validate_mapping(CATALOG, (1,))
    catalog = CATALOG.model_copy(deep=True)
    catalog.entries[2].status = "Deprecated"
    with pytest.raises(ClassificationError):
        proposal.validate_mapping(catalog, (1, 2))
