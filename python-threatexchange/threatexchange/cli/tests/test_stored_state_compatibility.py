# Copyright (c) Meta Platforms, Inc. and affiliates.

import csv
from io import StringIO
from pathlib import Path
from shutil import copyfile
from typing import NoReturn

import pytest

from threatexchange.cli.dataset.selection import DatasetSubcommandsImpl
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI

_FIXTURE = Path(__file__).resolve().parents[3] / "tests/fixtures/cli_state/1.2.18"
_SENTINEL = "pytx compatibility sentinel violet orchard"


def test_reopens_previous_release_raw_text_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    # Copy only the reviewed, checked-in state; never load an external pickle.
    for name in (
        "config.json",
        "collab_configs/CompatSmoke.json",
        "fetched/local_file/CompatSmoke.state.pickle",
        "index/raw_text.index",
    ):
        source = _FIXTURE / name
        if not source.is_file() or source.resolve() != source:
            pytest.fail(f"Missing or unsafe historical fixture file: {name}")
        target = state / name
        target.parent.mkdir(parents=True, exist_ok=True)
        copyfile(source, target)

    def unexpected_refresh(*args: object, **kwargs: object) -> NoReturn:
        pytest.fail(
            "Expected the CLI to read historical state without fetching or rebuilding"
        )

    monkeypatch.setattr(FetchCommand, "execute", unexpected_refresh)
    monkeypatch.setattr(LocalFileSignalExchangeAPI, "fetch_iter", unexpected_refresh)
    monkeypatch.setattr(DatasetSubcommandsImpl, "rebuild", unexpected_refresh)
    cli = ThreatExchangeCLIE2eHelper()
    cli._state_dir = state

    output = cli.cli_call("dataset", "csv", "-s", "raw_text", "-c", "CompatSmoke")
    assert list(csv.reader(StringIO(output))) == [
        ["signal_type", "signal_str", "collab", "category", "tags"],
        ["raw_text", _SENTINEL, "CompatSmoke", "INVESTIGATION_SEED", ""],
    ]

    query = tmp_path / "query.txt"
    query.write_text(_SENTINEL, encoding="utf-8")
    match_args = ("match", "-S", "raw_text", "text", str(query))
    assert (
        cli.cli_call(*match_args).strip()
        == "raw_text 100% (CompatSmoke) INVESTIGATION_SEED"
    )
    query.write_text("zzz", encoding="utf-8")
    assert cli.cli_call(*match_args).strip() == ""
