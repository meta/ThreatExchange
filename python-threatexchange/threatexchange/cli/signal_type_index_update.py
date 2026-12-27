# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Bring a stored signal type index up to date with its banks."""

import typing as t

from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import IBankStore, ISignalTypeIndexStore


def add_new_bank_content_to_index(
    signal_type: t.Type[SignalType],
    bank_store: IBankStore,
    index_store: ISignalTypeIndexStore,
) -> int:
    """
    Add the bank content added since the index was built, and store it.

    Builds the index if there isn't one. Returns how many signals were added.
    Content changed or removed since the index was built isn't updated: a
    full rebuild does that.
    """
    target = bank_store.get_current_index_build_target(signal_type)
    checkpoint = index_store.get_last_index_build_checkpoint(signal_type)
    if checkpoint == target:
        return 0
    index = index_store.get_signal_type_index(signal_type)
    if checkpoint is None:
        index = None
    new = [
        (i.signal_val, i.bank_content_id)
        for i in bank_store.bank_yield_content(
            signal_type, after=None if index is None else checkpoint, until=target
        )
    ]
    if not new:
        # Not stored, since writing a large index for nothing is slow
        return 0
    if index is None:
        index = signal_type.get_index_cls().build(new)
    else:
        index.add_all(new)
    index_store.store_signal_type_index(signal_type, index, target)
    return len(new)
