# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
from pathlib import Path

import pytest

from threatexchange.cli.history_store import FileHistoryStore
from threatexchange.storage.interfaces import SignalQueryHistoryRecord


@pytest.fixture
def state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    state_dir = tmp_path / "state %#"
    monkeypatch.setenv("TX_STATEDIR", str(state_dir))
    return state_dir


def test_round_trip_and_retention(state_dir: Path) -> None:
    store = FileHistoryStore.init(2)
    old = SignalQueryHistoryRecord("raw_hash", "", {"pdq": "a" * 64})
    file = SignalQueryHistoryRecord(
        "file", "./samples//synth\udcffétique.png", {"pdq": "b" * 64}
    )
    url = SignalQueryHistoryRecord(
        "url",
        "https://history.invalid/synthetic.png?view=full#frame",
        {"pdq": "c" * 64, "md5": "d" * 32},
    )
    assert store.append(old) == old.id
    assert store.append(file) == file.id

    reopened = FileHistoryStore.init(2)
    assert reopened.append(url) == url.id
    assert reopened.list(10) == [url, file]
    assert reopened.list(1) == [url]
    assert reopened.get(file.id) == file
    assert reopened.get(old.id) is None
    assert len({old.id, file.id, url.id}) == 3


def test_reads_legacy_record_without_content_type(state_dir: Path) -> None:
    legacy = {
        "kind": "file",
        "content_ref": "synthetic.mp4",
        "signal_type_name_to_signal": {"video_md5": "a" * 32},
        "id": "legacy-record",
        "timestamp": 1234567890,
    }
    state_dir.mkdir()
    (state_dir / "history.json").write_text(
        json.dumps({"records": [legacy]}), encoding="utf-8"
    )

    assert FileHistoryStore.init().list() == [
        SignalQueryHistoryRecord(
            "file",
            "synthetic.mp4",
            {"video_md5": "a" * 32},
            id="legacy-record",
            timestamp=1234567890,
            content_type_name=None,
        )
    ]


def test_reappend_same_id_replaces(state_dir: Path) -> None:
    store = FileHistoryStore.init(3)
    first = SignalQueryHistoryRecord("raw_hash", "", {"pdq": "a" * 64})
    second = SignalQueryHistoryRecord("raw_hash", "", {"pdq": "b" * 64})
    store.append(first)
    store.append(second)
    updated = SignalQueryHistoryRecord("raw_hash", "", {"pdq": "c" * 64}, id=first.id)
    store.append(updated)
    assert store.list(10) == [updated, second]


def test_unlimited(state_dir: Path) -> None:
    store = FileHistoryStore.init(None)
    records = [
        SignalQueryHistoryRecord("raw_hash", "", {"pdq": f"{i:064x}"}) for i in range(5)
    ]
    for record in records:
        store.append(record)
    assert store.list(10) == records[::-1]


def test_reads_do_not_create_history(state_dir: Path) -> None:
    store = FileHistoryStore.init(2)
    assert store.list(2) == []
    assert store.get("missing") is None
    assert not state_dir.exists()


def test_bounds(state_dir: Path) -> None:
    with pytest.raises(ValueError, match="positive"):
        FileHistoryStore.init(0)
    store = FileHistoryStore.init(1)
    store.append(SignalQueryHistoryRecord("raw_hash", "", {}))
    assert store.list(0) == []
    assert store.list(-1) == []


def test_invalid_file_is_not_overwritten(state_dir: Path) -> None:
    invalid = "{"
    history_file = state_dir / "history" / "records.json"
    history_file.parent.mkdir(parents=True)
    history_file.write_text(invalid, encoding="utf-8")
    store = FileHistoryStore(history_file, 2)
    with pytest.raises(ValueError, match="Invalid CLI history file"):
        store.list(2)
    with pytest.raises(ValueError, match="Invalid CLI history file"):
        store.append(SignalQueryHistoryRecord("raw_hash", "", {}))
    assert history_file.read_text(encoding="utf-8") == invalid
