"""Select GHCR tags for the verified image from the GitHub event."""

import json
import os
import re
from pathlib import Path


def image_tags(event: str, ref: str, *, prerelease: bool) -> str:
    if event == "push" and ref == "refs/heads/main":
        return "develop"
    if event == "release" and not prerelease:
        number = r"(?:0|[1-9][0-9]*)"
        match = re.fullmatch(rf"refs/tags/v?({number}\.{number}\.{number})", ref)
        if match:
            return f"{match[1]} latest"
    return ""


if __name__ == "__main__":
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    tags = image_tags(
        os.environ["GITHUB_EVENT_NAME"],
        os.environ["GITHUB_REF"],
        prerelease=payload.get("release", {}).get("prerelease", True),
    )
    print(f"tags={tags}")
