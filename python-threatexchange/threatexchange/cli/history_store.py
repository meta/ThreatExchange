# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import os
import sqlite3
import stat
from contextlib import closing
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


def _check_history_path(path: Path, *, create_dirs: bool) -> None:
    if os.name != "posix":
        raise NotImplementedError("Private CLI history requires POSIX permissions")
    root = Path(path.anchor)
    for directory in reversed(path.parents):
        if create_dirs and not directory.is_dir():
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
            or (directory == path.parent and info.st_mode & 0o077)
        ):
            raise PermissionError(f"Unsafe CLI history directory: {directory}")


def _connect(path: Path) -> sqlite3.Connection:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise PermissionError("CLI history database must be private")
    # Allow SQLite to recover an interrupted write, but never create a database here.
    return sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)


class _CliHistoryStore:
    """Store one record per invocation, retaining the newest 1,000 or all with None."""

    def __init__(self, state_dir: Path, retention: int | None = 1000) -> None:
        if retention is not None and retention < 1:
            raise ValueError("History retention must be positive or None")
        self._path = state_dir.resolve() / "history" / "invocations.sqlite3"
        self._retention = retention

    def record(self, sources: tuple[SourceHashes, ...]) -> str:
        """Persist references and hashes together, without saving the input contents."""
        payload = json.dumps(
            [
                (s.kind, "stdin" if s.kind == "stdin" else s.reference, s.hashes)
                for s in sources
            ]
        )
        _check_history_path(self._path, create_dirs=True)
        # SQLite inherits the database file's mode for its rollback journal.
        try:
            os.close(os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        with closing(_connect(self._path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS invocation "
                "(id INTEGER PRIMARY KEY AUTOINCREMENT, sources TEXT NOT NULL)"
            )
            cursor = db.execute(
                "INSERT INTO invocation (sources) VALUES (?)", (payload,)
            )
            if self._retention is not None:
                db.execute(
                    "DELETE FROM invocation WHERE id <= "
                    "(SELECT id FROM invocation ORDER BY id DESC LIMIT 1 OFFSET ?)",
                    (self._retention,),
                )
            return f"m{cursor.lastrowid}"

    def list_records(self) -> list[HistoryRecord]:
        """Return newest first, without creating state if history does not exist."""
        try:
            self._path.lstat()
        except FileNotFoundError:
            return []
        _check_history_path(self._path, create_dirs=False)
        with closing(_connect(self._path)) as db:
            db.execute("BEGIN")
            if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone() is None:
                return []  # First write has not committed (or was rolled back).
            return [
                HistoryRecord(
                    f"m{row_id}",
                    tuple(
                        SourceHashes(kind, ref, tuple(TypedHash(*h) for h in hashes))
                        for kind, ref, hashes in json.loads(payload)
                    ),
                )
                for row_id, payload in db.execute(
                    "SELECT id, sources FROM invocation ORDER BY id DESC"
                )
            ]
