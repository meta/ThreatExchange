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
    _HistoryCommitUncertainError,
)

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Private POSIX history")

_SOURCES = (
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


def test_default_retention_and_unbounded(tmp_path: Path) -> None:
    store = _CliHistoryStore(tmp_path, retention=None)
    for _ in range(1000):
        store.record(_SOURCES[:1])
    assert store.record(_SOURCES[:1]) == "m1001"
    assert [record.id for record in store.list_records()] == [
        f"m{i}" for i in range(1001, 0, -1)
    ]
    capped = _CliHistoryStore(tmp_path)
    assert len(capped.list_records()) == 1001  # Only writes prune.
    assert capped.record(_SOURCES[:1]) == "m1002"
    assert [record.id for record in store.list_records()] == [
        f"m{i}" for i in range(1002, 2, -1)
    ]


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


@pytest.mark.parametrize("existing", [False, True])
def test_interrupted_write_leaves_last_snapshot(tmp_path: Path, existing: bool) -> None:
    store = _CliHistoryStore(tmp_path, retention=1)
    if existing:
        store.record(_SOURCES)
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            """
import os, sys
from pathlib import Path
from threatexchange.cli.history_store import SourceHashes, _CliHistoryStore

def exit_before_replace(src, dst):
    assert src.is_file()
    assert src.stat().st_mode & 0o777 == 0o600
    os._exit(42)

os.replace = exit_before_replace
_CliHistoryStore(Path(sys.argv[1]), retention=1).record(
    (SourceHashes('file', 'uncommitted', ()),)
)
""",
            str(tmp_path),
        ],
        timeout=10,
        check=False,
    )
    assert result.returncode == 42
    expected = [HistoryRecord("m1", _SOURCES)] if existing else []
    history = tmp_path / "history"
    assert (history / "invocations.json.tmp").is_file()
    assert store.list_records() == expected
    next_id = "m2" if existing else "m1"
    assert store.record(()) == next_id
    assert store.list_records() == [HistoryRecord(next_id, ())]
    assert not (history / "invocations.json.tmp").exists()


def test_concurrent_writers_preserve_all_records(tmp_path: Path) -> None:
    workers = []
    try:
        for worker_id in range(4):
            workers.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-c",
                        """
import sys
from pathlib import Path
from threatexchange.cli.history_store import SourceHashes, TypedHash, _CliHistoryStore

store = _CliHistoryStore(Path(sys.argv[1]))
assert sys.stdin.buffer.read(1) == b'!'
for i in range(24):
    source = SourceHashes('file', f'{sys.argv[2]}-{i}', (TypedHash('test', str(i)),))
    print(store.record((source,)), flush=True)
""",
                        str(tmp_path),
                        str(worker_id),
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
            )
        for worker in workers:
            assert worker.stdin is not None
            worker.stdin.write(b"!")
            worker.stdin.flush()
        ids_by_reference = {}
        for worker_id, worker in enumerate(workers):
            stdout, _ = worker.communicate(timeout=15)
            assert worker.returncode == 0
            ids = stdout.decode().splitlines()
            assert len(ids) == 24
            for i, record_id in enumerate(ids):
                ids_by_reference[f"{worker_id}-{i}"] = record_id
    finally:
        for worker in workers:
            if worker.poll() is None:
                worker.kill()
            worker.communicate(timeout=5)
    records = _CliHistoryStore(tmp_path).list_records()
    assert [record.id for record in records] == [f"m{i}" for i in range(96, 0, -1)]
    assert {r.sources[0].reference: r.id for r in records} == ids_by_reference


@pytest.mark.parametrize(
    "payload",
    [
        b'{"next_id":',
        b'{"next_id": true, "records": []}',
        b'{"next_id": 2, "next_id": 1, "records": []}',
        b'{"next_id": 4, "records": [[1, []]]}',
        b'{"next_id": 2, "records": [[1, [["file", "example", [["pdq", 1]]]]]]}',
    ],
)
def test_corrupt_snapshot_fails_without_rewriting(
    tmp_path: Path, payload: bytes
) -> None:
    store = _CliHistoryStore(tmp_path)
    store.record(())
    path = tmp_path / "history" / "invocations.json"
    path.write_bytes(payload)
    with pytest.raises(ValueError, match="Invalid CLI history snapshot"):
        store.list_records()
    with pytest.raises(ValueError, match="Invalid CLI history snapshot"):
        store.record(_SOURCES)
    assert path.read_bytes() == payload


@pytest.mark.parametrize("suffix", ["", "-journal", "-wal", "-shm"])
def test_refuses_sqlite_draft_files_without_modifying_them(
    tmp_path: Path, suffix: str
) -> None:
    directory = tmp_path / "history"
    directory.mkdir(mode=0o700)
    legacy = directory / f"invocations.sqlite3{suffix}"
    legacy.touch(mode=0o600)
    legacy.write_bytes(b"synthetic draft state")
    store = _CliHistoryStore(tmp_path)
    with pytest.raises(RuntimeError, match="SQLite draft history found"):
        store.list_records()
    with pytest.raises(RuntimeError, match="SQLite draft history found"):
        store.record(_SOURCES)
    assert list(directory.iterdir()) == [legacy]
    assert legacy.read_bytes() == b"synthetic draft state"


def test_first_write_syncs_parent_entries_before_replacing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "nested" / "state"
    snapshot = state / "history" / "invocations.json"
    syncs = set()
    fsync = os.fsync
    replace = os.replace

    def track_directory_sync(fd: int) -> None:
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            syncs.add(info.st_ino)
        fsync(fd)

    def check_parent_entries_then_replace(src: Path, dest: Path) -> None:
        assert {p.stat().st_ino for p in (state, state.parent, tmp_path)} <= syncs
        replace(src, dest)

    monkeypatch.setattr(os, "fsync", track_directory_sync)
    monkeypatch.setattr(os, "replace", check_parent_entries_then_replace)
    assert _CliHistoryStore(state).record(_SOURCES) == "m1"
    assert snapshot.parent.stat().st_ino in syncs


def test_first_write_beneath_search_only_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    boundary = tmp_path / "boundary"
    state = boundary / "state"
    state.mkdir(parents=True, mode=0o700)
    boundary.chmod(0o111)
    real_access, real_open = os.access, os.open

    # Model an unprivileged process even under the test's user namespace.
    def check_access(path: Path, mode: int) -> bool:
        return (
            False if path == boundary and mode == os.W_OK else real_access(path, mode)
        )

    def check_open(path: Path, flags: int, mode: int = 0o777) -> int:
        if path == boundary:
            raise PermissionError("search-only ancestor")
        return real_open(path, flags, mode)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "access", check_access)
            patch.setattr(os, "open", check_open)
            assert _CliHistoryStore(state).record(_SOURCES) == "m1"
    finally:
        boundary.chmod(0o700)


def test_directory_open_failure_does_not_replace_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _CliHistoryStore(tmp_path, retention=1)
    store.record(_SOURCES)
    real_open = os.open

    def fail_directory_open(path: Path, flags: int, mode: int = 0o777) -> int:
        if path == tmp_path / "history" and flags & os.O_DIRECTORY:
            raise PermissionError("synthetic directory open failure")
        return real_open(path, flags, mode)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", fail_directory_open)
        with pytest.raises(PermissionError, match="synthetic directory open failure"):
            store.record(())
    assert store.list_records() == [HistoryRecord("m1", _SOURCES)]
    assert store.record(()) == "m2"


def test_directory_sync_failure_reports_visible_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _CliHistoryStore(tmp_path, retention=1)
    store.record(_SOURCES)
    fsync = os.fsync

    def fail_directory_sync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("synthetic directory sync failure")
        fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_directory_sync)
        with pytest.raises(_HistoryCommitUncertainError, match="durability"):
            store.record(())
    assert store.list_records() == [HistoryRecord("m2", ())]
    assert store.record(_SOURCES) == "m3"


@pytest.mark.parametrize("umask", [0o000, 0o477])
def test_only_new_history_storage_is_private(tmp_path: Path, umask: int) -> None:
    tmp_path.chmod(0o755)
    store = _CliHistoryStore(tmp_path)
    old_umask = os.umask(0)
    try:
        store.record(_SOURCES)
    finally:
        os.umask(old_umask)
    history_dir = tmp_path / "history"
    history_inode = history_dir.stat().st_ino
    snapshot = history_dir / "invocations.json"
    snapshot_inode = snapshot.stat().st_ino
    old_umask = os.umask(umask)
    try:
        assert store.record(()) == "m2"
    finally:
        os.umask(old_umask)
    assert history_dir.stat().st_ino == history_inode
    assert snapshot.stat().st_ino != snapshot_inode
    assert _CliHistoryStore(tmp_path).list_records()[0] == HistoryRecord("m2", ())
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o755
    assert stat.S_IMODE(history_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    assert list(history_dir.iterdir()) == [snapshot]


def test_restrictive_umask_does_not_poison_missing_state(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = _CliHistoryStore(state)
    old_umask = os.umask(0o477)
    try:
        with pytest.raises(PermissionError, match="Cannot initialize CLI history"):
            store.record(_SOURCES)
    finally:
        os.umask(old_umask)
    assert not list(tmp_path.iterdir())
    assert store.record(_SOURCES) == "m1"
    assert store.list_records() == [HistoryRecord("m1", _SOURCES)]


def test_interrupted_directory_creation_can_be_retried(tmp_path: Path) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            """
import os, sys
from pathlib import Path
from threatexchange.cli.history_store import _CliHistoryStore

mkdir = Path.mkdir
def exit_after_mkdir(self, *args, **kwargs):
    mkdir(self, *args, **kwargs)
    if self.name == 'history':
        os._exit(42)

os.umask(0o077)
Path.mkdir = exit_after_mkdir
_CliHistoryStore(Path(sys.argv[1])).record(())
""",
            str(tmp_path),
        ],
        timeout=10,
        check=False,
    )
    assert result.returncode == 42
    store = _CliHistoryStore(tmp_path)
    assert store.list_records() == []
    assert not list((tmp_path / "history").iterdir())
    assert store.record(_SOURCES) == "m1"
    assert store.list_records() == [HistoryRecord("m1", _SOURCES)]


def test_write_refuses_shared_writable_state(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(PermissionError, match="Unsafe CLI history directory"):
        _CliHistoryStore(shared / "missing").record(_SOURCES)
    assert not list(shared.iterdir())


@pytest.mark.parametrize("name", ["invocations.json", "invocations.json.tmp"])
def test_write_refuses_symlink_at_storage_path(tmp_path: Path, name: str) -> None:
    directory = tmp_path / "history"
    directory.mkdir(mode=0o700)
    target = tmp_path / "target"
    target.write_bytes(b"unrelated data")
    (directory / name).symlink_to(target)
    with pytest.raises(PermissionError, match="private regular files"):
        _CliHistoryStore(tmp_path).record(_SOURCES)
    assert target.read_bytes() == b"unrelated data"
