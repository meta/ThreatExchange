# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Copying the legacy CLI fetched state into the exchange store, on upgrading.

Deprecated, with CliSimpleState.
"""

import typing as t

from threatexchange.cli.storage.deprecated.legacy_fetched_state import CliSimpleState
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
    One time, on upgrading: copy the legacy fetched state into the
    exchange store, so the fetch resumes instead of starting over, and
    matching doesn't lose records while it catches up.

    Only done if the exchange store has never completed a fetch for this
    collab. The records and checkpoint are committed together, with the
    checkpoint written last, so if this is interrupted, the next fetch
    tries again, merging into the records already copied.

    Returns the copied checkpoint, or None if nothing was copied.
    """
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
