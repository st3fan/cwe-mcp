"""Read MITRE's CWE 5.1 XML into validated catalog records."""

from xml.etree import ElementTree as ET

from .catalog import (
    Catalog,
    CatalogEntry,
    ExternalReference,
    Grouping,
    MappingNotes,
    Relationship,
    View,
    Weakness,
)

MAX_XML_BYTES = 32 * 1024 * 1024
_CWE = "{http://cwe.mitre.org/cwe-8}"
_XHTML = "{http://www.w3.org/1999/xhtml}"
_BLOCKS = {_XHTML + tag for tag in ("p", "div", "li", "tr", "td", "th", "caption")}


class _CatalogTree(ET.TreeBuilder):
    """Reject DTDs before expansion and keep XHTML line breaks in plain text."""

    depth = 0

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("Catalog DTDs are not supported")

    def start(self, tag: str, attrs: dict[str, str]) -> ET.Element:
        self.depth += 1
        if self.depth > 64:
            raise ValueError("Catalog XML nesting limit exceeded")
        if not tag.startswith((_CWE, _XHTML)):
            raise ValueError("Unexpected catalog XML namespace")
        if tag in _BLOCKS or tag == _XHTML + "br":
            self.data("\n")
        if tag == _XHTML + "img":
            self.data(attrs.get("alt", ""))
        return super().start(tag.removeprefix(_CWE), attrs)

    def end(self, tag: str) -> ET.Element:
        element = super().end(tag.removeprefix(_CWE))
        self.depth -= 1
        if tag in _BLOCKS:
            self.data("\n")
        return element


def _content(node: ET.Element) -> str:
    text = "".join(node.itertext())
    if node.tag == "Example_Code":
        return "\n".join(line for line in text.splitlines() if line.strip())
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def _text(node: ET.Element, field: str) -> str | None:
    elements = node.findall(field)
    if len(elements) > 1:
        raise ValueError(f"Duplicate {field} in {node.tag}")
    return _content(elements[0]) if elements else None


def _cwe_id(node: ET.Element, attribute: str) -> int:
    # Pydantic also accepts numeric strings like '1.0' and '1_0' as integers.
    value = node.get(attribute, "")
    if not value.isascii() or not value.isdecimal():
        raise ValueError(f"Invalid {attribute} in {node.tag}")
    return int(value)


def _notes(node: ET.Element) -> MappingNotes:
    notes = node.findall("Mapping_Notes")
    if len(notes) != 1:
        raise ValueError("Expected one Mapping_Notes per entry")
    mapping = notes[0]
    if mapping.find("Usage/*") is not None:
        raise ValueError("Expected plain text in mapping Usage")
    return MappingNotes.model_validate(
        {
            "usage": _text(mapping, "Usage"),
            "rationale": _text(mapping, "Rationale"),
            "comments": _text(mapping, "Comments"),
            "reasons": [r.get("Type") for r in mapping.findall("Reasons/Reason")],
            "suggestions": [
                {"cwe_id": _cwe_id(s, "CWE_ID"), "comment": s.get("Comment")}
                for s in mapping.findall("Suggestions/Suggestion")
            ],
        }
    )


def _relationships(node: ET.Element) -> list[Relationship]:
    container, expected = {
        "Weakness": ("Related_Weaknesses", "Related_Weakness"),
        "Grouping": ("Relationships", "Has_Member"),
        "View": ("Members", "Has_Member"),
    }[node.tag]
    edges = node.findall(f"{container}/*")
    if any(edge.tag != expected for edge in edges):
        raise ValueError(f"Unexpected relationship in {container}")
    return [
        Relationship.model_validate(
            {
                "nature": "HasMember"
                if edge.tag == "Has_Member"
                else edge.get("Nature"),
                "target_id": _cwe_id(edge, "CWE_ID"),
                "view_id": _cwe_id(edge, "View_ID"),
                "ordinal": edge.get("Ordinal"),
                "chain_id": _cwe_id(edge, "Chain_ID")
                if "Chain_ID" in edge.attrib
                else None,
                "dimensions": [
                    (d.get("Type"), _content(d))
                    for d in edge.findall("Dimensions/Dimension")
                ],
            }
        )
        for edge in edges
    ]


def _entry(node: ET.Element) -> CatalogEntry:
    common = {
        "id": _cwe_id(node, "ID"),
        "name": node.get("Name"),
        "status": node.get("Status"),
        "mapping": _notes(node),
        "relationships": _relationships(node),
        "references": [
            {
                "reference_id": r.get("External_Reference_ID"),
                "section": r.get("Section"),
            }
            for r in node.findall("References/Reference")
        ],
    }
    if node.tag == "Grouping":
        return Grouping.model_validate({**common, "summary": _text(node, "Summary")})
    if node.tag == "View":
        return View.model_validate(
            {
                **common,
                "view_type": node.get("Type"),
                "objective": _text(node, "Objective"),
                "filter": _text(node, "Filter"),
            }
        )
    return Weakness.model_validate(
        {
            **common,
            "abstraction": node.get("Abstraction"),
            "structure": node.get("Structure"),
            "description": _text(node, "Description"),
            "extended_description": _text(node, "Extended_Description"),
            "alternate_terms": [
                {
                    "term": _text(t, "Term"),
                    "description": _text(t, "Description"),
                    "roles": [_content(r) for r in t.findall("Role")],
                }
                for t in node.findall("Alternate_Terms/Alternate_Term")
            ],
            "platforms": [
                {
                    "kind": p.tag,
                    "name": p.get("Name"),
                    "platform_class": p.get("Class"),
                    "prevalence": p.get("Prevalence"),
                    "note": _text(p, "Note"),
                }
                for p in node.findall("Applicable_Platforms/*")
            ],
            "demonstrative_examples": [
                {
                    "example_id": example.get("Demonstrative_Example_ID"),
                    "parts": [
                        {
                            "kind": part.tag,
                            "text": _content(part),
                            "language": part.get("Language"),
                            "nature": part.get("Nature"),
                        }
                        for part in example
                    ],
                }
                for example in node.findall(
                    "Demonstrative_Examples/Demonstrative_Example"
                )
            ],
            "observed_examples": [
                {
                    "reference": _text(o, "Reference"),
                    "description": _text(o, "Description"),
                    "link": _text(o, "Link"),
                    "rationales": [_content(r) for r in o.findall("Rationale")],
                }
                for o in node.findall("Observed_Examples/Observed_Example")
            ],
            "mitigations": [
                {
                    "mitigation_id": m.get("Mitigation_ID"),
                    "phases": [_content(p) for p in m.findall("Phase")],
                    "custom_phases": [
                        (p.get("Domain"), _content(p))
                        for p in m.findall("Custom_Phase")
                    ],
                    "strategy": _text(m, "Strategy"),
                    "description": _text(m, "Description"),
                    "effectiveness": _text(m, "Effectiveness"),
                    "effectiveness_notes": _text(m, "Effectiveness_Notes"),
                }
                for m in node.findall("Potential_Mitigations/Mitigation")
            ],
        }
    )


def parse_catalog(xml: bytes) -> Catalog:
    """Parse a complete XML release without fetching schemas or following links."""
    if len(xml) > MAX_XML_BYTES:
        raise ValueError("Catalog XML exceeds 32 MiB")
    try:
        root = ET.fromstring(xml, parser=ET.XMLParser(target=_CatalogTree()))
    except (ET.ParseError, LookupError) as exc:
        raise ValueError("Malformed catalog XML") from exc
    if root.tag != "Weakness_Catalog" or root.get("Name") != "CWE":
        raise ValueError("Expected a CWE Weakness_Catalog")
    schema = root.get("{http://www.w3.org/2001/XMLSchema-instance}schemaLocation")
    if schema is not None and schema.split() != [
        "http://cwe.mitre.org/cwe-8",
        "http://cwe.mitre.org/data/xsd/cwe_schema_v8.0.xsd",
    ]:
        raise ValueError("Unsupported CWE schema")

    sections = {
        "Weaknesses": "Weakness",
        "Groupings": "Grouping",
        "Views": "View",
        "External_References": "External_Reference",
    }
    entries: dict[int, CatalogEntry] = {}
    references: dict[str, ExternalReference] = {}
    for section in root:
        expected = sections.pop(section.tag, None)
        if expected is None:
            raise ValueError(f"Unexpected or duplicate section: {section.tag}")
        for node in section:
            if node.tag != expected:
                raise ValueError(f"Expected {expected} in {section.tag}")
            if node.tag == "External_Reference":
                key = node.get("Reference_ID")
                if not key or key in references:
                    raise ValueError("Missing or duplicate external reference ID")
                references[key] = ExternalReference.model_validate(
                    {
                        "title": _text(node, "Title"),
                        "authors": [_content(a) for a in node.findall("Author")],
                        "url": _text(node, "URL"),
                        "alternate_url": _text(node, "Alt_URL"),
                        "publication": _text(node, "Publication"),
                        "publisher": _text(node, "Publisher"),
                        "year": _text(node, "Publication_Year"),
                        "edition": _text(node, "Edition"),
                    }
                )
            else:
                entry = _entry(node)
                if entry.id in entries:
                    raise ValueError(f"Duplicate CWE-{entry.id}")
                entries[entry.id] = entry
    return Catalog.model_validate(
        {
            "version": root.get("Version"),
            "release_date": root.get("Date"),
            "entries": entries,
            "external_references": references,
        }
    )
