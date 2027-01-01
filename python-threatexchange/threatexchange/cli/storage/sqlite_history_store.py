# Copyright (c) Meta Platforms, Inc. and affiliates.

"""The CLI's match history, in SQLite."""

import json
import sqlite3

from threatexchange.storage.interfaces import (
    SignalQueryHistoryRecord,
    ISignalQueryHistoryStore,
)

_SCHEMA = """
    CREATE TABLE IF NOT EXISTS match_history (
        id TEXT PRIMARY KEY,
        timestamp INTEGER NOT NULL,
        kind TEXT NOT NULL,
        content_type_name TEXT NOT NULL,
        -- UTF-8, but a BLOB because file names may not be valid unicode
        content_ref BLOB NOT NULL,
        signals TEXT NOT NULL  -- JSON, by signal type name
    )
    """


class SqliteHistoryStore(ISignalQueryHistoryStore):
    """
    The CLI's match history, in the db it's given (see sqlite_db.py).

    This never commits: the caller does.
    """

    def __init__(self, db: sqlite3.Connection, limit: int | None = 1_000_000) -> None:
        if limit is not None and limit < 1:
            raise ValueError("History limit must be positive")
        self._db = db
        self._limit = limit
        db.execute(_SCHEMA)

    def list(self, last_n: int | None = None) -> list[SignalQueryHistoryRecord]:
        # A negative LIMIT is no limit
        limit = -1 if last_n is None else max(last_n, 0)
        rows = self._db.execute(
            "SELECT * FROM match_history ORDER BY rowid DESC LIMIT ?", (limit,)
        )
        return [_to_record(row) for row in rows]

    def append(self, record: SignalQueryHistoryRecord) -> str:
        self._db.execute(
            "INSERT OR REPLACE INTO match_history"
            " (id, timestamp, kind, content_type_name, content_ref, signals)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (
                record.id,
                record.timestamp,
                record.kind,
                record.content_type_name,
                record.content_ref.encode("utf-8", "surrogatepass"),
                json.dumps(record.signal_type_name_to_signal),
            ),
        )
        if self._limit is not None:
            # By rowid, as counting 1M rows on every append is slow
            self._db.execute(
                "DELETE FROM match_history"
                " WHERE rowid <= (SELECT max(rowid) FROM match_history) - ?",
                (self._limit,),
            )
        return record.id

    def get(self, id: str) -> SignalQueryHistoryRecord | None:
        row = self._db.execute(
            "SELECT * FROM match_history WHERE id = ?", (id,)
        ).fetchone()
        return None if row is None else _to_record(row)


def _to_record(row: sqlite3.Row) -> SignalQueryHistoryRecord:
    return SignalQueryHistoryRecord(
        kind=row["kind"],
        content_ref=row["content_ref"].decode("utf-8", "surrogatepass"),
        signal_type_name_to_signal=json.loads(row["signals"]),
        content_type_name=row["content_type_name"],
        id=row["id"],
        timestamp=row["timestamp"],
    )
