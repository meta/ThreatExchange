# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

import pytest

from threatexchange.cli.history_store import FileHistoryStore
from threatexchange.storage.interfaces import HistoryRecord, SourceHashes, TypedHash


def test_round_trip_and_retention(tmp_path: Path) -> None:
    state_dir = tmp_path / "state %#"
    store = FileHistoryStore.init(2, state_dir=state_dir)
    sources = (
        SourceHashes(
            "file", "./samples//synth\udcffétique.png", (TypedHash("pdq", "a" * 64),)
        ),
        SourceHashes(
            "url",
            "https://history.invalid/synthetic.png?view=full#frame",
            (TypedHash("pdq", "b" * 64), TypedHash("pdq", "c" * 64)),
        ),
        SourceHashes("stdin", "stdin", (TypedHash("video_md5", "d" * 32),)),
    )
    old = store.append(HistoryRecord(()))
    kept = store.append(
        HistoryRecord((*sources[:-1], SourceHashes("stdin", "-", sources[-1].hashes)))
    )

    reopened = FileHistoryStore.init(2, state_dir=state_dir)
    latest = reopened.append(HistoryRecord(sources[:1]))
    expected = HistoryRecord(sources, kept)
    assert reopened.list(10) == [HistoryRecord(sources[:1], latest), expected]
    assert reopened.list(1) == [HistoryRecord(sources[:1], latest)]
    assert reopened.get(kept) == expected
    assert reopened.get(old) is None
    assert len({old, kept, latest}) == 3


def test_reads_do_not_create_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TX_STATEDIR", str(tmp_path / "not-created"))
    store = FileHistoryStore.init(2)
    assert store.list(2) == []
    assert store.get("missing") is None
    assert not list(tmp_path.iterdir())


def test_batch_returns_ids_in_input_order_and_preserves_retention(
    tmp_path: Path,
) -> None:
    store = FileHistoryStore.init(2, state_dir=tmp_path)
    assert store.append_many([]) == []
    assert not list(tmp_path.iterdir())

    inputs = [HistoryRecord((SourceHashes("file", f"{i}.jpg", ()),)) for i in range(3)]
    ids = store.append_many(inputs)
    assert len(set(ids)) == 3
    assert store.list(3) == [HistoryRecord(inputs[i].sources, ids[i]) for i in (2, 1)]
    assert store.get(ids[0]) is None


def test_bounds(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="positive"):
        FileHistoryStore.init(0, state_dir=tmp_path)
    store = FileHistoryStore.init(1, state_dir=tmp_path)
    store.append(HistoryRecord(()))
    assert store.list(0) == []
    with pytest.raises(ValueError, match="negative"):
        store.list(-1)


def test_invalid_file_is_not_overwritten(tmp_path: Path) -> None:
    invalid = "{"
    history_file = tmp_path / "history" / "records.json"
    history_file.parent.mkdir()
    history_file.write_text(invalid, encoding="utf-8")
    store = FileHistoryStore.init(2, state_dir=tmp_path)
    with pytest.raises(ValueError, match="Invalid CLI history file"):
        store.list(2)
    with pytest.raises(ValueError, match="Invalid CLI history file"):
        store.append(HistoryRecord(()))
    assert history_file.read_text(encoding="utf-8") == invalid
