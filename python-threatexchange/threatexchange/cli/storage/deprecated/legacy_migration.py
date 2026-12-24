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
