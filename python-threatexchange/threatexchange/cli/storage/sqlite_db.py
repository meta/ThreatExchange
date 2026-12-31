# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
The SQLite database that CLI stores share.

Each store takes the connection and creates its own tables. Stores never
commit: the CLI commits once, when a command succeeds. A command commits
earlier only before something that can't be rolled back, such as sending to an
exchange or writing an index file.
"""

import pathlib
import sqlite3

DB_FILENAME = "state.db"


def connect(path: pathlib.Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Another tx process may be storing a large fetch, so wait longer than the
    # default 5s for it
    db = sqlite3.connect(path, timeout=60)
    db.row_factory = sqlite3.Row
    # Off by default, and set per connection. It's silently ignored inside a
    # transaction, which is why this doesn't use connect(autocommit=False):
    # that always has one open. The default mode doesn't commit by itself
    # either: it opens a transaction before the first write.
    db.execute("PRAGMA foreign_keys = ON")
    assert db.execute("PRAGMA foreign_keys").fetchone()[0], "no foreign key support"
    return db
