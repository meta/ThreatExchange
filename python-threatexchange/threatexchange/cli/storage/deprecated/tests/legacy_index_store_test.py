# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

import pytest

from threatexchange.cli.storage.deprecated.legacy_index_store import CliIndexStore
from threatexchange.signal_type.url import URLSignal


@pytest.mark.parametrize(
    "only_types, remaining",
    [
        (None, []),
        ([], ["url.index", "raw_text.index"]),
        ([URLSignal], ["raw_text.index"]),
    ],
)
def test_index_clear_basename(tmp_path: Path, only_types, remaining: list[str]) -> None:
    directory = tmp_path / "nested" / "indexes"
    directory.mkdir(parents=True)
    for name in ("url.index", "raw_text.index", "keep.txt"):
        (directory / name).write_text("private fixture")
    CliIndexStore(directory).clear(only_types)
    assert sorted(p.name for p in directory.glob("*.index")) == sorted(remaining)
    assert (directory / "keep.txt").read_text() == "private fixture"
