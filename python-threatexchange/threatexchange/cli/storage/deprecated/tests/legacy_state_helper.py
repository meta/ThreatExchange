# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Writes legacy CLI state, as releases before the exchange store did."""

import pathlib
import pickle
import typing as t

from threatexchange.cli.storage.deprecated.legacy_fetched_state import CliSimpleState
from threatexchange.cli.storage.tests.store_test_helper import open_store
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    record_key_to_str,
)
from threatexchange.exchanges.fetch_state import FetchDelta
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPI,
    TSignalExchangeAPICls,
)


def write_legacy_fetched_state(
    state_dir: pathlib.Path,
    api_cls: TSignalExchangeAPICls,
    collab_name: str,
    delta: FetchDelta,
) -> pathlib.Path:
    """Write a collab's legacy fetched state file, as CliSimpleState did."""
    file = CliSimpleState(
        api_cls, state_dir / "fetched" / api_cls.get_name()
    ).collab_file(collab_name)
    file.parent.mkdir(parents=True, exist_ok=True)
    with file.open("wb") as f:
        pickle.dump(delta, f)
    return file


def replace_exchange_store_with_legacy_state(
    state_dir: pathlib.Path,
    apis: t.Sequence[t.Type[SignalExchangeAPI]],
    collab_name: str,
) -> pathlib.Path:
    """
    Turn a collab's records and checkpoint in the exchange store into legacy
    fetched state, and delete them from it: as if fetched by a release
    from before it existed.

    The records are written in key order, so copying them back gives content
    ids in that order.
    """
    store = open_store(list(apis), state_dir)
    collab = store.exchange_get(collab_name)
    assert collab is not None
    checkpoint = store.exchange_get_fetch_checkpoint(collab_name)
    assert checkpoint is not None
    records = sorted(
        store.exchange_yield_data(collab_name),
        key=lambda item: record_key_to_str(item[0]),
    )
    delta = FetchDelta(dict(records), checkpoint)
    api_cls = store.exchange_apis_get_installed()[collab.api]
    # Keep only the config, and give out content ids from 1 again
    store.exchange_delete(collab_name)
    store.exchange_update(collab, create=True)
    store._db.execute("DELETE FROM sqlite_sequence")
    return write_legacy_fetched_state(state_dir, api_cls, collab_name, delta)
