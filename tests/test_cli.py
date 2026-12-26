import subprocess
import sys
from importlib.metadata import version
from pathlib import Path


def run_cli(cwd: Path, option: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [Path(sys.executable).with_name("cwe-mcp"), option],
        cwd=cwd,
        env={"NO_COLOR": "1"},
        check=False,
        capture_output=True,
        text=True,
    )


def test_help(tmp_path: Path) -> None:
    result = run_cli(tmp_path, "--help")
    assert result.returncode == 0, result.stderr
    assert "--version" in result.stdout


def test_version(tmp_path: Path) -> None:
    result = run_cli(tmp_path, "--version")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"cwe-mcp {version('cwe-mcp')}"


def test_unknown_option(tmp_path: Path) -> None:
    result = run_cli(tmp_path, "--unknown")
    assert result.returncode != 0
    assert "--unknown" in result.stderr
