# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Writes legacy CLI state, as releases before the exchange store did."""

import pathlib
import pickle
import shutil
import typing as t

from threatexchange.cli.storage.deprecated.legacy_fetched_state import CliSimpleState
from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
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
    fetched state, and delete the exchange store: as if fetched by a release
    from before it existed.
    """
    store = FileExchangeAndBankStore(list(apis), state_dir)
    collab = store.exchange_get(collab_name)
    assert collab is not None
    checkpoint = store.exchange_get_fetch_checkpoint(collab_name)
    assert checkpoint is not None
    delta = FetchDelta(dict(store.exchange_yield_data(collab_name)), checkpoint)
    api_cls = store.exchange_apis_get_installed()[collab.api]
    shutil.rmtree(store.exchange_status_dir)
    shutil.rmtree(store.exchange_data_dir)
    for f in state_dir.glob("bank_content*"):
        f.unlink()
    return write_legacy_fetched_state(state_dir, api_cls, collab_name, delta)
