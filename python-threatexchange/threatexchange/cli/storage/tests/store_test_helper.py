# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import sqlite3
import typing as t
import weakref

from threatexchange.cli.storage import sqlite_db
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    SqliteExchangeAndBankStore,
)
from threatexchange.cli.storage.sqlite_history_store import SqliteHistoryStore


def open_store(
    apis: t.Sequence[t.Any], state_dir: pathlib.Path, **kwargs: t.Any
) -> SqliteExchangeAndBankStore:
    """A store on its own connection, which commits every write itself"""
    db = _connect(state_dir)
    store = SqliteExchangeAndBankStore(db, apis, **kwargs)
    weakref.finalize(store, db.close)  # pytest fails on unclosed dbs
    return store


def open_history_store(state_dir: pathlib.Path, **kwargs: t.Any) -> SqliteHistoryStore:
    """Like open_store"""
    db = _connect(state_dir)
    store = SqliteHistoryStore(db, **kwargs)
    weakref.finalize(store, db.close)
    return store


def _connect(state_dir: pathlib.Path) -> sqlite3.Connection:
    db = sqlite_db.connect(state_dir / sqlite_db.DB_FILENAME)
    db.isolation_level = None
    return db
