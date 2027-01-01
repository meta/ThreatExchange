# Copyright (c) Meta Platforms, Inc. and affiliates.

from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest

from threatexchange.cli.storage import sqlite_db, sqlite_history_store
from threatexchange.cli.storage.sqlite_history_store import SqliteHistoryStore
from threatexchange.cli.storage.tests.store_test_helper import open_history_store
from threatexchange.storage.interfaces import SignalQueryHistoryRecord


def test_round_trip_and_retention(tmp_path: Path) -> None:
    store = open_history_store(tmp_path, limit=2)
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

    reopened = open_history_store(tmp_path, limit=2)
    assert reopened.append(url) == url.id
    assert reopened.list(10) == [url, file]
    assert reopened.list(1) == [url]
    assert reopened.get(file.id) == file
    assert reopened.get(old.id) is None
    assert len({old.id, file.id, url.id}) == 3


def test_reappend_same_id_replaces(tmp_path: Path) -> None:
    store = open_history_store(tmp_path, limit=3)
    first = SignalQueryHistoryRecord("raw_hash", "", {"pdq": "a" * 64})
    second = SignalQueryHistoryRecord("raw_hash", "", {"pdq": "b" * 64})
    store.append(first)
    store.append(second)
    updated = SignalQueryHistoryRecord("raw_hash", "", {"pdq": "c" * 64}, id=first.id)
    store.append(updated)
    assert store.list(10) == [updated, second]


def test_unlimited(tmp_path: Path) -> None:
    store = open_history_store(tmp_path, limit=None)
    records = [
        SignalQueryHistoryRecord("raw_hash", "", {"pdq": f"{i:064x}"}) for i in range(5)
    ]
    for record in records:
        store.append(record)
    assert store.list(10) == records[::-1]


def test_empty(tmp_path: Path) -> None:
    store = open_history_store(tmp_path, limit=2)
    assert store.list(2) == []
    assert store.get("missing") is None


def test_bounds(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="positive"):
        SqliteHistoryStore(Mock(), 0)
    store = open_history_store(tmp_path, limit=1)
    store.append(SignalQueryHistoryRecord("raw_hash", "", {}))
    assert store.list(0) == []
    assert store.list(-1) == []


def test_iter_recent_allows_writes_between_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sqlite_history_store, "_HISTORY_BATCH_SIZE", 2)
    path = tmp_path / sqlite_db.DB_FILENAME
    with (
        closing(sqlite_db.connect(path)) as writer,
        closing(sqlite_db.connect(path)) as reader,
    ):
        # A reader that leaves a cursor open would block this commit.
        writer.execute("PRAGMA busy_timeout = 0")
        write_store = SqliteHistoryStore(writer, limit=5)
        read_store = SqliteHistoryStore(reader)
        records = [SignalQueryHistoryRecord("file", f"{i}.jpg", {}) for i in range(5)]
        for record in records:
            write_store.append(record)
        writer.commit()

        scan = read_store.iter_recent()
        assert next(scan) == records[-1]
        latest = SignalQueryHistoryRecord("file", "latest.jpg", {})
        write_store.append(latest)
        writer.commit()

        # The append is newer than this scan, and it expired the oldest record.
        assert list(scan) == records[-2:0:-1]
        assert list(read_store.iter_recent(3)) == [latest, records[-1], records[-2]]
        assert list(read_store.iter_recent(0)) == []
        assert list(read_store.iter_recent(-1)) == []
