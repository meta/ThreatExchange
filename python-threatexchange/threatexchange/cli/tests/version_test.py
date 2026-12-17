# Copyright (c) Meta Platforms, Inc. and affiliates.

from importlib import metadata
import pathlib
import subprocess
import typing as t
from unittest import mock

import pytest

from threatexchange.cli import version
from threatexchange.cli.version import LOCAL_INSTALL_MARKER, get_version


def _layout(
    root: pathlib.Path, *, marker: bool, version_txt: t.Optional[str]
) -> pathlib.Path:
    """<root>/version.txt and <root>/threatexchange/cli/, like the repo"""
    cli_dir = root / "threatexchange" / "cli"
    cli_dir.mkdir(parents=True)
    if marker:
        (cli_dir / LOCAL_INSTALL_MARKER).write_text("marker")
    if version_txt is not None:
        (root / "version.txt").write_text(version_txt)
    return cli_dir


@pytest.fixture
def installed_version() -> t.Iterator[mock.MagicMock]:
    with mock.patch.object(version.metadata, "version", return_value="1.2.19") as fake:
        yield fake


@pytest.fixture
def not_installed(installed_version: mock.MagicMock) -> mock.MagicMock:
    installed_version.side_effect = metadata.PackageNotFoundError("threatexchange")
    return installed_version


def _git_returns(stdout: str) -> t.Any:
    return mock.patch.object(
        version.subprocess,
        "run",
        return_value=subprocess.CompletedProcess([], 0, stdout=stdout),
    )


def test_installed_package(
    tmp_path: pathlib.Path, installed_version: mock.MagicMock
) -> None:
    cli_dir = _layout(tmp_path, marker=False, version_txt=None)
    assert get_version(cli_dir) == "1.2.19"


def test_wheel_shipped_with_marker(
    tmp_path: pathlib.Path, installed_version: mock.MagicMock
) -> None:
    # threatexchange<=1.2.19 wheels contain the marker but no version.txt,
    # which crashed `tx --version` with FileNotFoundError
    cli_dir = _layout(tmp_path, marker=True, version_txt=None)
    assert get_version(cli_dir) == "1.2.19"


def test_source_checkout(
    tmp_path: pathlib.Path, installed_version: mock.MagicMock
) -> None:
    cli_dir = _layout(tmp_path, marker=True, version_txt="1.3.0\n")
    with _git_returns("abc123\n"):
        assert get_version(cli_dir) == "1.3.0 dev-abc123"


def test_source_checkout_without_git(
    tmp_path: pathlib.Path, installed_version: mock.MagicMock
) -> None:
    cli_dir = _layout(tmp_path, marker=True, version_txt="1.3.0")
    with mock.patch.object(version.subprocess, "run", side_effect=FileNotFoundError):
        assert get_version(cli_dir) == "1.3.0 dev-???"


def test_source_checkout_empty_version_txt(
    tmp_path: pathlib.Path, installed_version: mock.MagicMock
) -> None:
    cli_dir = _layout(tmp_path, marker=True, version_txt="")
    with _git_returns(""):
        assert get_version(cli_dir) == "1.2.19 dev-???"


def test_source_checkout_nothing_known(
    tmp_path: pathlib.Path, not_installed: mock.MagicMock
) -> None:
    cli_dir = _layout(tmp_path, marker=True, version_txt="")
    with _git_returns(""):
        assert get_version(cli_dir) == "??? dev-???"


def test_no_package_metadata(
    tmp_path: pathlib.Path, not_installed: mock.MagicMock
) -> None:
    cli_dir = _layout(tmp_path, marker=False, version_txt=None)
    assert get_version(cli_dir) == "unknown"


def test_this_checkout() -> None:
    # Unmocked: the repo has both the marker and version.txt
    repo_version = (
        (pathlib.Path(version.__file__).resolve().parents[2] / "version.txt")
        .read_text()
        .strip()
    )
    assert get_version().startswith(f"{repo_version} dev-")
