import pytest
from image_index import image_tags


@pytest.mark.parametrize(
    ("event", "ref", "prerelease", "expected"),
    [
        ("push", "refs/heads/main", False, "develop"),
        ("push", "refs/heads/feature", False, ""),
        ("push", "refs/tags/v1.2.3", False, ""),
        ("pull_request", "refs/heads/main", False, ""),
        ("release", "refs/tags/v1.2.3", False, "1.2.3 latest"),
        ("release", "refs/tags/0.10.0", False, "0.10.0 latest"),
        ("release", "refs/tags/v1.2.3", True, ""),
        ("release", "refs/tags/1.2.3-rc.1", False, ""),
        ("release", "refs/tags/v1.02.3", False, ""),
        ("release", "refs/tags/data-cwe-5.1-r1", False, ""),
    ],
)
def test_image_tags(event: str, ref: str, prerelease: bool, expected: str) -> None:
    assert image_tags(event, ref, prerelease=prerelease) == expected
