"""Assemble the two tested Skopeo directories before granting registry access."""

import hashlib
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


def assemble(index: Path) -> None:
    index.mkdir()
    manifests = []
    for arch in ("amd64", "arm64"):
        source = Path(f"image-{arch}")
        raw = (source / "manifest.json").read_bytes()
        manifest = json.loads(raw)
        config = json.loads(
            (source / manifest["config"]["digest"].removeprefix("sha256:")).read_bytes()
        )
        if (config["os"], config["architecture"]) != ("linux", arch):
            raise ValueError(f"Expected linux/{arch}")
        if config["config"]["Healthcheck"]["Test"] != [
            "CMD",
            "python",
            "healthcheck.py",
        ]:
            raise ValueError("Missing Docker health check")

        # Skopeo's dir: transport shares blobs and names child manifests by digest.
        digest = hashlib.sha256(raw).hexdigest()
        (index / f"{digest}.manifest.json").write_bytes(raw)
        for blob in source.iterdir():
            target = index / blob.name
            if blob.name != "manifest.json" and not target.exists():
                target.hardlink_to(blob)
        manifests.append(
            {
                "mediaType": manifest["mediaType"],
                "size": len(raw),
                "digest": f"sha256:{digest}",
                "platform": {"os": "linux", "architecture": arch},
            }
        )
    listing = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
        "manifests": manifests,
    }
    (index / "manifest.json").write_text(json.dumps(listing))


if __name__ == "__main__":
    assemble(Path("index"))
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    tags = image_tags(
        os.environ["GITHUB_EVENT_NAME"],
        os.environ["GITHUB_REF"],
        prerelease=payload.get("release", {}).get("prerelease", True),
    )
    print(f"tags={tags}")
