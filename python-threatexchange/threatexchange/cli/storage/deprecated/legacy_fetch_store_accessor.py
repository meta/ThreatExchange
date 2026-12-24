# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import dataclass
import pathlib
import typing as t

from threatexchange.cli.storage.deprecated.legacy_fetched_state import CliSimpleState
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPI,
    TSignalExchangeAPICls,
)


@dataclass
class FetchStoreAccessor:
    """Open CLI fetched-state stores on demand for each API.

    Temporary until the CLI switches to the unified ISignalExchangeStore interface.
    """

    _get_fetched_state_dir: t.Callable[[], pathlib.Path]
    _api_by_name: t.Mapping[str, TSignalExchangeAPICls]
    _get_collabs: t.Callable[[], t.Sequence[CollaborationConfigBase]]

    def empty(self) -> bool:
        """Check whether any selected collaboration has stored state."""
        collabs = self._get_collabs()
        return not any(
            collab for collab in collabs if self.get_for_collab(collab).exists(collab)
        )

    def get_for_api(self, api: t.Type[SignalExchangeAPI]) -> CliSimpleState:
        return CliSimpleState(api, self._get_fetched_state_dir() / f"{api.get_name()}/")

    def get_for_collab(self, collab: CollaborationConfigBase) -> CliSimpleState:
        return self.get_for_api(self._api_by_name[collab.api])
