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
_VIDEO_MD5 = "e50c366f61b0b3f194df5fd1340216ea"
_PDQ_HASHES = (
    "99da02cf75abeabe989bc5f654a292ba03f2abe3fd3a04df0ec64debbadf19a6",
    "de6123cdf7135022909272bf01dc6056a876af2fe1890b70801e05a81975e8bb",
    "f1bb666b09373d79c33c0095f795a955d46f23b294c6ca7a9173086ed486c2e5",
)


def test_reopens_previous_release_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    # Copy only the reviewed, checked-in state; never load an external pickle.
    for name in (
        "config.json",
        "collab_configs/CompatSmoke.json",
        "fetched/local_file/CompatSmoke.state.pickle",
        "index/raw_text.index",
        "index/video_md5.index",
        "index/pdq.index",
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

    rebuild = DatasetSubcommandsImpl.rebuild
    monkeypatch.setattr(FetchCommand, "execute", unexpected_refresh)
    monkeypatch.setattr(LocalFileSignalExchangeAPI, "fetch_iter", unexpected_refresh)
    monkeypatch.setattr(DatasetSubcommandsImpl, "rebuild", unexpected_refresh)
    cli = ThreatExchangeCLIE2eHelper()
    cli._state_dir = state

    rows = csv.reader(StringIO(cli.cli_call("dataset", "csv", "-c", "CompatSmoke")))
    assert next(rows) == ["signal_type", "signal_str", "collab", "category", "tags"]
    cases = (
        ("raw_text", "text", (_SENTINEL,), "zzz", "100%"),
        ("video_md5", "video", (_VIDEO_MD5,), "0c862be8ffb18218e6e1a46ce23ed493", "-"),
        (
            "pdq",
            "photo",
            _PDQ_HASHES,
            "c4692b69fb90566d16c38ae56118b6697e163b490f7ec5bfb06e773772410362",
            "0",
        ),
    )
    assert sorted(rows) == sorted(
        [signal_type, signal, "CompatSmoke", "INVESTIGATION_SEED", ""]
        for signal_type, _, signals, _, _ in cases
        for signal in signals
    )

    query = tmp_path / "query.txt"

    def assert_matches(pdq_miss_output: str = "") -> None:
        for signal_type, content_type, signals, miss, score in cases:
            mode = () if signal_type == "raw_text" else ("-H",)
            args = ("match", *mode, "-S", signal_type, content_type, str(query))
            for signal in signals:
                query.write_text(signal, encoding="utf-8")
                assert cli.cli_call(*args).strip() == (
                    f"{signal_type} {score} (CompatSmoke) INVESTIGATION_SEED"
                )
            query.write_text(miss, encoding="utf-8")
            expected = pdq_miss_output if signal_type == "pdq" else ""
            assert cli.cli_call(*args).strip() == expected

    assert_matches()

    # Labeling builds bank content indices with only what it labeled, which
    # must not hide the records fetched by the previous release
    pdq_miss = cases[2][3]
    cli.cli_call("label", "confirmed", "--bank", "-e", "CompatSmoke", "pdq", pdq_miss)
    assert (state / "index/pdq.index2").is_file()
    assert_matches()

    # A full rebuild copies the records into banks, and replaces the indices
    monkeypatch.setattr(DatasetSubcommandsImpl, "rebuild", rebuild)
    cli.cli_call("dataset", "rebuild-indices")
    assert list((state / "index").glob("*.index")) == []
    assert sorted(p.name for p in (state / "index").glob("*.index2")) == [
        "pdq.index2",
        "raw_text.index2",
        "video_md5.index2",
    ]
    # What was labeled now matches too
    assert_matches("pdq 0 (CompatSmoke-CONFIRMED) POSITIVE_CLASS")
