from datetime import date
from pathlib import Path

import pytest

from cwe_mcp.catalog_xml import parse_catalog

XML = (Path(__file__).parent / "fixtures" / "catalog.xml").read_bytes()


def test_mapping_guidance_and_optional_fields() -> None:
    catalog = parse_catalog(XML)
    assert catalog.version == "5.1"
    assert catalog.release_date == date(2026, 12, 16)
    review = catalog.entries[1]
    assert review.mapping.usage == "Allowed-with-Review"
    assert review.eligibility == "review_required"
    assert review.mapping.rationale == "Read carefully."
    assert review.mapping.comments == "Consider context."
    assert review.mapping.reasons == ("Frequent Misuse", "CWE Overlap")
    (suggestion,) = review.mapping.suggestions
    assert (suggestion.cwe_id, suggestion.comment) == (2, "Check this alternative.")

    minimal = catalog.entries[2]
    assert minimal.kind == "weakness"
    assert minimal.eligibility == "eligible"
    assert minimal.extended_description is None
    assert minimal.mitigations == ()
    assert catalog.entries[3].mapping.usage == "Discouraged"
    assert catalog.entries[3].eligibility == "excluded"


@pytest.mark.parametrize(
    ("status", "usage"),
    [("Usable", "Prohibited"), ("Deprecated", "Allowed"), ("Obsolete", "Allowed")],
)
def test_excluded_weakness_still_resolves(status: str, usage: str) -> None:
    xml = XML.replace(b"Usable", status.encode()).replace(
        b">Allowed<", f">{usage}<".encode()
    )
    entry = parse_catalog(xml).entries[2]
    assert entry.name == "Second"
    assert entry.status == status
    assert entry.mapping.usage == usage
    assert entry.eligibility == "excluded"


def test_view_specific_edges_and_excluded_containers() -> None:
    entries = parse_catalog(XML.replace(b"Prohibited", b"Allowed")).entries
    edges = entries[1].relationships
    assert [(e.nature, e.target_id, e.view_id, e.ordinal) for e in edges] == [
        ("ChildOf", 2, 5, "Primary"),
        ("ChildOf", 3, 6, None),
    ]
    assert edges[0].dimensions == (("Language-Type", "Example"),)
    assert entries[2].relationships == ()
    group, view = entries[4], entries[5]
    assert group.kind == "grouping" and group.summary == "A collection."
    assert view.kind == "view" and view.objective == "Organize entries."
    assert group.eligibility == view.eligibility == "excluded"
    assert group.relationships[0].nature == "HasMember"
    assert group.relationships[0].target_id == 1
    assert view.relationships[0].target_id == 4


def test_preserves_context_and_resolves_citations_separately_from_entries() -> None:
    catalog = parse_catalog(XML)
    entry = catalog.entries[1]
    assert entry.kind == "weakness" and entry.abstraction == "Variant"
    assert entry.description == "A specific case & context."
    assert entry.extended_description == "One.\nTwo.\nThree."
    assert entry.alternate_terms[0].roles == ("Acronym", "Legacy")
    language, technology = entry.platforms
    assert (language.name, language.note) == ("Python", "Language note.")
    assert (technology.kind, technology.platform_class) == ("Technology", "Web Based")
    intro, code, body = entry.demonstrative_examples[0].parts
    assert (intro.text, body.text) == ("Start.", "End.")
    assert (code.kind, code.nature, code.language) == ("Example_Code", "Good", "Python")
    assert code.text == "if a < b:\n    check()"
    assert entry.observed_examples[0].link == "https://example.org/report"
    assert entry.mitigations[0].phases == ("Architecture and Design", "Implementation")
    assert entry.mitigations[0].description == "Check both cases."
    (citation,) = entry.references
    assert (citation.reference_id, citation.section) == ("1", "Part A")
    assert catalog.external_references[citation.reference_id].title == "First source"


@pytest.mark.parametrize(
    ("original", "replacement", "error"),
    [
        (b"cwe-8", b"cwe-7", "namespace"),
        (b"v8.0.xsd", b"v8.1.xsd", "schema"),
        (b'Version="5.1"', b'Version="5.0"', "version"),
        (b"</Weakness_Catalog>", b"", "Malformed"),
        (b'<Grouping ID="4"', b'<Grouping ID="2"', "Duplicate CWE-2"),
        (b'<Weakness ID="1"', b'<Weakness ID="0"', "id"),
        (b"<Description>Minimal.</Description>", b"", "description"),
        (b"<Mapping_Notes>", b"<Mapping_Notes/><Mapping_Notes>", "Mapping_Notes"),
        (b"Allowed-with-Review", b"Unknown", "usage"),
        (b"</Usage>", b"</Usage><Usage>Allowed</Usage>", "Duplicate Usage"),
        (b'CWE_ID="2"', b'CWE_ID="2.0"', "Invalid CWE_ID"),
        (b'CWE_ID="2"', b'CWE_ID="99"', "Invalid target"),
        (b'CWE_ID="2"', b'CWE_ID="4"', "Invalid target"),
        (b'View_ID="5"', b'View_ID="1"', "Invalid view"),
        (b'Suggestion CWE_ID="2"', b'Suggestion CWE_ID="99"', "Invalid suggestion"),
        (
            b'External_Reference_ID="1"',
            b'External_Reference_ID="2"',
            "Unknown reference",
        ),
    ],
)
def test_invalid_catalog(original: bytes, replacement: bytes, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        parse_catalog(XML.replace(original, replacement, 1))


def test_rejects_dtd_before_entity_expansion_even_in_utf16() -> None:
    dtd = '<!DOCTYPE Weakness_Catalog [<!ENTITY label "Allowed">]>'
    xml = dtd + XML.decode().replace("Allowed-with-Review", "&label;")
    with pytest.raises(ValueError, match="DTD"):
        parse_catalog(xml.encode("utf-16"))


def test_rejects_excessive_nesting() -> None:
    xml = XML.replace(b"Minimal.", b"<h:div>" * 65 + b"text" + b"</h:div>" * 65)
    with pytest.raises(ValueError, match="nesting"):
        parse_catalog(xml)
