# Copyright (c) Meta Platforms, Inc. and affiliates.

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from threatexchange.cli.history_store import (
    HistoryRecord,
    SourceHashes,
    TypedHash,
    _CliHistoryStore,
)

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Private POSIX history")

_SOURCES = (
    SourceHashes("file", "./samples//synthetic.png", (TypedHash("pdq", "a" * 64),)),
    SourceHashes(
        "url",
        "https://history.invalid/synthetic.png?view=full#frame",
        (TypedHash("pdq", "b" * 64), TypedHash("pdq", "c" * 64)),
    ),
    SourceHashes("stdin", "stdin", (TypedHash("video_md5", "d" * 32),)),
)


def test_records_round_trip_newest_first(tmp_path: Path) -> None:
    state_dir = tmp_path / "state %#"
    store = _CliHistoryStore(state_dir)
    stdin = SourceHashes("stdin", "not a source reference", _SOURCES[-1].hashes)
    assert store.record((*_SOURCES[:-1], stdin)) == "m1"
    assert store.record(_SOURCES[:1]) == "m2"
    assert _CliHistoryStore(state_dir).list_records() == [
        HistoryRecord("m2", _SOURCES[:1]),
        HistoryRecord("m1", _SOURCES),
    ]


@pytest.mark.parametrize("unbounded", [False, True])
def test_default_retention_and_unbounded(tmp_path: Path, unbounded: bool) -> None:
    store = (
        _CliHistoryStore(tmp_path, retention=None)
        if unbounded
        else _CliHistoryStore(tmp_path)
    )
    for _ in range(1001):
        store.record(_SOURCES[:1])
    ids = [record.id for record in store.list_records()]
    assert ids == [f"m{i}" for i in range(1001, 0 if unbounded else 1, -1)]


def test_rotated_ids_keep_increasing_after_reopen(tmp_path: Path) -> None:
    store = _CliHistoryStore(tmp_path, retention=1)
    assert store.record(_SOURCES) == "m1"
    assert store.record(_SOURCES) == "m2"
    reopened = _CliHistoryStore(tmp_path, retention=1)
    assert reopened.record(_SOURCES) == "m3"
    assert reopened.list_records() == [HistoryRecord("m3", _SOURCES)]


def test_empty_listing_does_not_create_history(tmp_path: Path) -> None:
    assert _CliHistoryStore(tmp_path / "missing").list_records() == []
    assert not list(tmp_path.iterdir())
    assert _CliHistoryStore(tmp_path).list_records() == []
    assert not list(tmp_path.iterdir())


def test_listing_recovers_interrupted_first_write(tmp_path: Path) -> None:
    history_dir = tmp_path / "history"
    history_dir.mkdir(mode=0o700)
    db_path = history_dir / "invocations.sqlite3"
    db_path.touch(mode=0o600)
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            """
import os, sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute('PRAGMA cache_size=2')
conn.execute('BEGIN IMMEDIATE')
conn.execute('CREATE TABLE invocation (id INTEGER PRIMARY KEY, sources TEXT)')
conn.execute('INSERT INTO invocation (sources) VALUES (?)', ('x' * 131_072,))
os._exit(0)  # Leave the uncommitted write and rollback journal on disk.
""",
            str(db_path),
        ],
        check=True,
        timeout=10,
    )
    assert db_path.stat().st_size > 0
    assert _CliHistoryStore(tmp_path).list_records() == []


def test_only_new_history_storage_is_private(tmp_path: Path) -> None:
    tmp_path.chmod(0o755)
    old_umask = os.umask(0)
    try:
        _CliHistoryStore(tmp_path).record(_SOURCES)
    finally:
        os.umask(old_umask)
    history_dir = tmp_path / "history"
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o755
    assert stat.S_IMODE(history_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((history_dir / "invocations.sqlite3").stat().st_mode) == 0o600


def test_write_refuses_shared_writable_state(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(PermissionError, match="Unsafe CLI history directory"):
        _CliHistoryStore(shared).record(_SOURCES)
    assert not list(shared.iterdir())
