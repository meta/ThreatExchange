# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Literal, NamedTuple


class TypedHash(NamedTuple):
    signal_type: str
    value: str


class SourceHashes(NamedTuple):
    kind: Literal["file", "url", "stdin"]
    reference: str  # Literal file or URL argument; ignored for stdin.
    hashes: tuple[TypedHash, ...]


class HistoryRecord(NamedTuple):
    id: str
    sources: tuple[SourceHashes, ...]


class _Snapshot(NamedTuple):
    next_id: int
    records: list[tuple[int, tuple[SourceHashes, ...]]]


class _HistoryCommitUncertainError(OSError):
    """The new snapshot is visible, but its durability could not be confirmed."""


def _check_directory_creation_mode(parent: Path) -> None:
    """Refuse a restrictive umask without publishing an unusable directory."""
    # POSIX has no side-effect-free getumask. Check with an empty scratch
    # directory rather than changing the process-wide mask or fixing modes
    # after the final path is visible to other writers.
    scratch = Path(tempfile.mkdtemp(prefix=".history-init-", dir=parent))
    try:
        if stat.S_IMODE(scratch.stat().st_mode) & 0o700 != 0o700:
            raise PermissionError("Cannot initialize CLI history with this umask")
    finally:
        scratch.rmdir()


def _check_history_dir(path: Path, *, create: bool) -> bool:
    """Check existing POSIX path components; create only missing directories."""
    if os.name != "posix":
        raise NotImplementedError("Private CLI history requires POSIX permissions")
    root = Path(path.anchor)
    for directory in (*reversed(path.parents), path):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            if not create:
                return False
            _check_directory_creation_mode(directory.parent)
            directory.mkdir(mode=0o700, exist_ok=True)
            info = directory.lstat()
        sticky = info.st_mode & stat.S_ISVTX
        # Root and system /tmp may have an unmapped owner in a user namespace.
        system_dir = directory == root or (
            directory == root / "tmp" and sticky and info.st_uid == root.stat().st_uid
        )
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_uid not in (0, os.getuid()) and not system_dir)
            or (info.st_mode & 0o022 and not sticky)
            or (directory == path and info.st_mode & 0o077)
        ):
            raise PermissionError(f"Unsafe CLI history directory: {directory}")
    return True


def _check_private_file(info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise PermissionError("CLI history files must be private regular files")


def _open_private_file(path: Path) -> int:
    _check_private_file(path.lstat())
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        _check_private_file(os.fstat(fd))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _check_for_sqlite_draft(directory: Path) -> None:
    # Refuse even a leftover sidecar: this replaces code in a draft, not user data.
    for suffix in ("", "-journal", "-wal", "-shm"):
        try:
            (directory / f"invocations.sqlite3{suffix}").lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError("SQLite draft history found; left untouched, no migration")


def _decode_sources(value: object) -> tuple[SourceHashes, ...]:
    if not isinstance(value, list):
        raise ValueError("Invalid CLI history snapshot")
    sources = []
    for row in value:
        if not isinstance(row, list) or len(row) != 3:
            raise ValueError("Invalid CLI history snapshot")
        kind, reference, entries = row
        if (
            kind not in ("file", "url", "stdin")
            or not isinstance(reference, str)
            or (kind == "stdin" and reference != "stdin")
            or not isinstance(entries, list)
        ):
            raise ValueError("Invalid CLI history snapshot")
        hashes = []
        for entry in entries:
            if (
                not isinstance(entry, list)
                or len(entry) != 2
                or not all(isinstance(part, str) for part in entry)
            ):
                raise ValueError("Invalid CLI history snapshot")
            hashes.append(TypedHash(*entry))
        sources.append(SourceHashes(kind, reference, tuple(hashes)))
    return tuple(sources)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Invalid CLI history snapshot")
    return result


def _read_snapshot(path: Path) -> _Snapshot:
    try:
        fd = _open_private_file(path)
    except FileNotFoundError:
        return _Snapshot(1, [])
    # A reader holds one complete inode even if a writer replaces the name.
    try:
        with os.fdopen(fd, encoding="utf-8") as file:
            data = json.load(file, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise ValueError("Invalid CLI history snapshot") from None
    if not isinstance(data, dict) or data.keys() != {"next_id", "records"}:
        raise ValueError("Invalid CLI history snapshot")
    next_id, rows = data["next_id"], data["records"]
    if type(next_id) is not int or not isinstance(rows, list):
        raise ValueError("Invalid CLI history snapshot")
    first_id = next_id - len(rows)
    if first_id < 1 or (not rows and next_id != 1):
        raise ValueError("Invalid CLI history snapshot")
    records = []
    for record_id, row in enumerate(rows, first_id):
        if (
            not isinstance(row, list)
            or len(row) != 2
            or type(row[0]) is not int
            or row[0] != record_id
        ):
            raise ValueError("Invalid CLI history snapshot")
        records.append((record_id, _decode_sources(row[1])))
    return _Snapshot(next_id, records)


def _sync_history_ancestors(directory: Path) -> None:
    """Make new directory entries durable before publishing the first snapshot."""
    # A cooperating writer may have created a private parent and exited before
    # syncing it. Walk up through every directory this store could have created.
    for parent in directory.parents:
        # A search-only ancestor cannot contain an entry we created. In
        # particular, it need not grant permission to open it for reading.
        if not os.access(parent, os.W_OK):
            break
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            break


def _replace_snapshot(
    path: Path, snapshot: _Snapshot, dir_fd: int, *, first_write: bool
) -> None:
    """Commit both records and the counter together; caller holds the writer lock."""
    if first_write:
        _sync_history_ancestors(path.parent)
    _write_and_replace(path, snapshot)
    try:
        os.fsync(dir_fd)
    except OSError as error:
        raise _HistoryCommitUncertainError(
            "CLI history was replaced, but its durability could not be confirmed"
        ) from error


def _write_and_replace(path: Path, snapshot: _Snapshot) -> None:
    temp = path.with_suffix(".json.tmp")
    try:
        _check_private_file(temp.lstat())
    except FileNotFoundError:
        pass
    else:
        # A prior process can die before replace. Never treat its temp as history.
        temp.unlink()
    payload = json.dumps(snapshot._asdict(), separators=(",", ":"))
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            # The owner must be able to read the new snapshot even after a
            # restrictive umask. This changes only the just-created file.
            os.fchmod(file.fileno(), 0o600)
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


class _CliHistoryStore:
    """
    Store one record per invocation, retaining the newest 1,000 or all with None.

    Each write replaces the whole snapshot, so its cost grows with retained history.
    """

    def __init__(self, state_dir: Path, retention: int | None = 1000) -> None:
        if retention is not None and retention < 1:
            raise ValueError("History retention must be positive or None")
        self._path = state_dir.resolve() / "history" / "invocations.json"
        self._retention = retention

    def record(self, sources: tuple[SourceHashes, ...]) -> str:
        """Persist references and hashes together, without saving the input contents."""
        _check_history_dir(self._path.parent, create=True)
        _check_for_sqlite_draft(self._path.parent)
        import fcntl  # History writes are supported only on POSIX.

        normalized = tuple(
            SourceHashes(
                s.kind, "stdin" if s.kind == "stdin" else s.reference, s.hashes
            )
            for s in sources
        )
        # Lock the private directory, whose inode does not change when the
        # snapshot is replaced. Reuse the descriptor to sync the rename.
        dir_fd = os.open(
            self._path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            next_id, records = _read_snapshot(self._path)
            records.append((next_id, normalized))
            if self._retention is not None:
                records = records[-self._retention :]
            _replace_snapshot(
                self._path,
                _Snapshot(next_id + 1, records),
                dir_fd,
                first_write=next_id == 1,
            )
        finally:
            os.close(dir_fd)
        return f"m{next_id}"

    def list_records(self) -> list[HistoryRecord]:
        """Return newest first, without creating state if history does not exist."""
        if not _check_history_dir(self._path.parent, create=False):
            return []
        _check_for_sqlite_draft(self._path.parent)
        return [
            HistoryRecord(f"m{record_id}", sources)
            for record_id, sources in reversed(_read_snapshot(self._path).records)
        ]
