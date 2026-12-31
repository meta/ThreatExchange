# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Copying the legacy CLI fetched state into the exchange store, on upgrading.

Deprecated, with CliSimpleState.
"""

import json
import logging
import pathlib
import sqlite3
import typing as t

from threatexchange.cli.storage.deprecated.legacy_fetched_state import CliSimpleState
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    SqliteExchangeAndBankStore,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import FetchCheckpointBase
from threatexchange.storage.interfaces import ISignalExchangeStore


def copy_legacy_fetched_state(
    exchanges: ISignalExchangeStore,
    store: CliSimpleState,
    collab: CollaborationConfigBase,
    stderr: t.Callable[[str], None],
) -> t.Optional[FetchCheckpointBase]:
    """
    The exchange store's checkpoint for a collab, copying the legacy fetched
    state into it first if there is none yet.

    One time, on upgrading: the copy lets the fetch resume instead of starting
    over, and lets `tx dataset` and the index rebuild see the records before
    the next fetch.

    Only done if the exchange store has never completed a fetch for this
    collab. A full refetch removes its checkpoint but not that, so an old
    legacy file isn't copied over newer records. The records and checkpoint
    are committed together, with the checkpoint written last, so if this is
    interrupted, the next call tries again, merging into the records already
    copied.
    """
    checkpoint = exchanges.exchange_get_fetch_checkpoint(collab.name)
    if checkpoint is not None:
        return checkpoint
    status = exchanges.exchange_get_fetch_status(collab.name)
    if status.last_fetch_complete_ts is not None:
        return None
    legacy = store.get_fetched(collab)
    if legacy is None or legacy.checkpoint is None:
        return None
    if legacy.checkpoint.is_stale():
        return None
    stderr(
        f"Copying {len(legacy.updates)} previously fetched records "
        "to the new storage (one time)..."
    )
    exchanges.exchange_commit_fetch(
        collab, None, dict(legacy.updates), legacy.checkpoint
    )
    return exchanges.exchange_get_fetch_checkpoint(collab.name)


def import_legacy_collab_configs(
    db: sqlite3.Connection,
    exchanges: SqliteExchangeAndBankStore,
    collab_dir: pathlib.Path,
) -> None:
    """
    Import collab_configs/*.json, where releases up to 1.2.18 kept them, once.

    user_version is set in the same transaction, so it's all or nothing. The
    files are left alone.
    """
    if db.execute("PRAGMA user_version").fetchone()[0] != 0:
        return
    # Check again with the db locked, in case another process just did it
    db.execute("BEGIN IMMEDIATE")
    if db.execute("PRAGMA user_version").fetchone()[0] != 0:
        db.rollback()
        return
    seen = set()
    for f in sorted(collab_dir.glob("*.json")):
        try:
            config = json.loads(f.read_text())
            name, api = config["name"], config["api"]
        except (ValueError, KeyError, TypeError):
            logging.exception("Failed to import collab config: %s", f)
            continue
        if name not in seen:
            seen.add(name)
            exchanges.exchange_import(name, api, json.dumps(config))
    db.execute("PRAGMA user_version = 1")
    db.commit()
