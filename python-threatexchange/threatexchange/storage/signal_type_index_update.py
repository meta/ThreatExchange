# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Bring a stored signal type index up to date with its banks."""

import logging
import typing as t

from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import (
    BankContentIterationItem,
    IBankStore,
    ISignalTypeIndexStore,
    SignalTypeIndexBuildCheckpoint,
)


def add_new_bank_content_to_index(
    signal_type: t.Type[SignalType],
    bank_store: IBankStore,
    index_store: ISignalTypeIndexStore,
) -> int:
    """
    Add the bank content added since the index was built, and store it.

    Returns how many signals were added. Content is found by id, since ids
    only increase, so content changed or removed since the last build isn't
    updated: a full rebuild does that. If there's no index, or the index or
    bank store can't add, it's built from all of the content instead.
    """
    checkpoint = index_store.get_last_index_build_checkpoint(signal_type)
    index = index_store.get_signal_type_index(signal_type)
    if checkpoint is None or index is None:
        return _build(signal_type, bank_store, index_store)
    try:
        new = list(
            bank_store.bank_yield_content(signal_type, after_id=checkpoint.last_item_id)
        )
        if new:
            index.add_all((i.signal_val, i.bank_content_id) for i in new)
    except NotImplementedError:
        logging.info("Can't add to the %s index, rebuilding", signal_type.get_name())
        return _build(signal_type, bank_store, index_store)
    if new:
        index_store.store_signal_type_index(
            signal_type, index, _advance(checkpoint, new)
        )
    return len(new)


def _build(
    signal_type: t.Type[SignalType],
    bank_store: IBankStore,
    index_store: ISignalTypeIndexStore,
) -> int:
    items = list(bank_store.bank_yield_content(signal_type))
    if items:
        index_store.store_signal_type_index(
            signal_type,
            signal_type.get_index_cls().build(
                (i.signal_val, i.bank_content_id) for i in items
            ),
            _advance(SignalTypeIndexBuildCheckpoint.get_empty(), items),
        )
    return len(items)


def _advance(
    checkpoint: SignalTypeIndexBuildCheckpoint,
    items: t.Sequence[BankContentIterationItem],
) -> SignalTypeIndexBuildCheckpoint:
    """
    The checkpoint after adding these items, as a full build would give.

    The id is the largest, which isn't always that of the latest item:
    updating content can change its timestamp but not its id.
    """
    return SignalTypeIndexBuildCheckpoint(
        last_item_timestamp=max(
            checkpoint.last_item_timestamp,
            *(i.bank_content_timestamp for i in items),
        ),
        last_item_id=max(checkpoint.last_item_id, *(i.bank_content_id for i in items)),
        total_hash_count=checkpoint.total_hash_count + len(items),
    )
