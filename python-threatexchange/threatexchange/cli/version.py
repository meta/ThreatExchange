# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Works out the version string that `tx --version` prints.
"""

from importlib import metadata
import pathlib
import subprocess
import typing as t

# Only present in a source checkout. pyproject.toml excludes it from the
# wheel and sdist: if it ever ships again, the version.txt check below keeps
# installed copies off the dev path.
LOCAL_INSTALL_MARKER = ".local_install_detection.txt"

UNKNOWN_VERSION = "unknown"

_CLI_DIR = pathlib.Path(__file__).resolve().parent


def get_version(cli_dir: pathlib.Path = _CLI_DIR) -> str:
    """
    The installed version (e.g. "1.2.19"), or "<version.txt> dev-<git hash>"
    for a source checkout. Never raises.
    """
    version_txt = cli_dir.parent.parent / "version.txt"
    if (cli_dir / LOCAL_INSTALL_MARKER).is_file() and version_txt.is_file():
        version = _read_text(version_txt) or _installed_version() or "???"
        return f"{version} dev-{_git_hash(cli_dir) or '???'}"
    return _installed_version() or UNKNOWN_VERSION


def _installed_version() -> t.Optional[str]:
    try:
        return metadata.version("threatexchange")
    except metadata.PackageNotFoundError:
        return None


def _read_text(path: pathlib.Path) -> str:
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _git_hash(cwd: pathlib.Path) -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
        ).stdout.strip()
    except OSError:  # git not installed
        return ""
