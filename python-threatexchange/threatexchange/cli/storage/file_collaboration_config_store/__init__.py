# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import logging
import pathlib
import typing as t

from dacite import WrongTypeError

from threatexchange.exchanges import collab_config
from threatexchange.exchanges.fetch_state import (
    FetchCheckpointBase,
    FetchedSignalMetadata,
    TUpdateRecordKey,
)
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPI,
    TSignalExchangeAPI,
    TSignalExchangeAPICls,
)
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage import interfaces as iface
from threatexchange.utils import dataclass_json


class FileCollaborationConfigStore(
    collab_config.CollaborationConfigStoreBase,
    iface.ISignalExchangeStore,
    iface.IBankStore,
):
    """Resolve CLI collaboration configs from JSON files under a CLI state directory."""

    def __init__(
        self,
        fetch_types: t.List[t.Union[SignalExchangeAPI, t.Type[SignalExchangeAPI]]],
        state_dir: pathlib.Path,
    ) -> None:
        self._dir = state_dir.expanduser()
        self._name_to_ctype = {ft.get_name(): ft.get_config_cls() for ft in fetch_types}
        self._api_by_name: t.Dict[str, TSignalExchangeAPICls] = {
            ft.get_name(): ft if isinstance(ft, type) else type(ft)
            for ft in fetch_types
        }
        self._cache: t.Optional[t.Dict[str, collab_config.CollaborationConfigBase]] = (
            None
        )

    @property
    def collab_dir(self) -> pathlib.Path:
        return self._dir / "collab_configs/"

    def path_for_collab_config(
        self, config: collab_config.CollaborationConfigBase
    ) -> pathlib.Path:
        return self.collab_dir / f"{config.name}.json"

    def get_collab_names_without_loading(self) -> t.List[str]:
        if self._cache is not None:
            return list(self._cache)
        return [str(p) for p in self.collab_dir.glob("*.json")]

    def get_all_collabs(self) -> t.List[collab_config.CollaborationConfigBase]:
        return list(self.exchanges_get().values())

    def exchanges_get(self) -> t.Mapping[str, collab_config.CollaborationConfigBase]:
        """Load only persisted configurations using their registered API types."""
        if self._cache is None:
            ret = []
            for f in self.collab_dir.glob("*.json"):
                if not f.is_file():
                    logging.warning("Ignoring strange file in collab dir: %s", f)
                    continue
                with f.open() as fp:
                    try:
                        content = json.load(fp)
                    except json.JSONDecodeError:
                        logging.exception("Failed to parse collab config: %s", f)
                        continue
                    ctype = None
                    if isinstance(content, dict):
                        ctype = self._name_to_ctype.get(
                            content.get("api")  # type: ignore
                        )
                    if ctype is None:
                        logging.warning("Ignoring collab config of unknown type: %s", f)
                        continue
                try:
                    config = dataclass_json.dataclass_load_dict(content, ctype)
                    ret.append(config)
                except WrongTypeError:
                    logging.exception("Failed to parse collab config: %s", f)
            self._cache = {c.name: c for c in ret}
        return dict(self._cache)

    def exchange_update(
        self, cfg: collab_config.CollaborationConfigBase, *, create: bool = False
    ) -> None:
        exists = self.exchange_get(cfg.name) is not None
        if create and exists:
            raise ValueError(f"Collaboration {cfg.name!r} already exists")
        if not create and not exists:
            raise ValueError(f"Collaboration {cfg.name!r} does not exist")
        self.update_collab(cfg)

    def exchange_delete(self, name: str) -> None:
        """Remove the config at its configured path, without touching fetched data."""
        cfg = self.exchange_get(name)
        if cfg is not None:
            self.delete_collab(cfg)

    def exchange_apis_get_configs(
        self,
    ) -> t.Mapping[str, iface.SignalExchangeAPIConfig]:
        # The CLI loads credentials separately in its command context.
        return {
            name: iface.SignalExchangeAPIConfig(api_cls=api)
            for name, api in self._api_by_name.items()
        }

    def exchange_get_client(
        self, collab_config: collab_config.CollaborationConfigBase
    ) -> TSignalExchangeAPI:
        return self._api_by_name[collab_config.api].for_collab(collab_config)

    # These operations are still handled outside the collaboration config store.
    def exchange_api_config_update(self, cfg: iface.SignalExchangeAPIConfig) -> None:
        raise NotImplementedError

    def exchange_get_fetch_status(self, name: str) -> iface.FetchStatus:
        raise NotImplementedError

    def exchange_get_fetch_checkpoint(
        self, name: str
    ) -> t.Optional[FetchCheckpointBase]:
        raise NotImplementedError

    def exchange_start_fetch(self, collab_name: str) -> None:
        raise NotImplementedError

    def exchange_complete_fetch(
        self, collab_name: str, *, is_up_to_date: bool, exception: bool
    ) -> None:
        raise NotImplementedError

    def exchange_commit_fetch(
        self,
        collab: collab_config.CollaborationConfigBase,
        old_checkpoint: t.Optional[FetchCheckpointBase],
        dat: t.Dict[t.Any, t.Any],
        checkpoint: FetchCheckpointBase,
    ) -> None:
        raise NotImplementedError

    def exchange_get_data(
        self, collab_name: str, key: TUpdateRecordKey
    ) -> FetchedSignalMetadata:
        raise NotImplementedError

    def get_banks(self) -> t.Mapping[str, iface.BankConfig]:
        """Expose persisted collaborations as banks without storing bank configs."""
        return {
            name: iface.BankConfig(name=name, matching_enabled_ratio=1.0)
            for name in self.exchanges_get()
        }

    def bank_update(
        self,
        bank: iface.BankConfig,
        *,
        create: bool = False,
        rename_from: t.Optional[str] = None,
    ) -> None:
        raise NotImplementedError("CLI banks are managed through collaborations")

    def bank_delete(self, name: str) -> None:
        raise NotImplementedError

    def bank_content_get(
        self, id: t.Iterable[int]
    ) -> t.Sequence[iface.BankContentConfig]:
        raise NotImplementedError

    def bank_content_get_signals(
        self, id: t.Iterable[int]
    ) -> t.Dict[int, t.Dict[str, str]]:
        raise NotImplementedError

    def bank_content_update(self, val: iface.BankContentConfig) -> None:
        raise NotImplementedError

    def bank_add_content(
        self,
        bank_name: str,
        content_signals: t.Dict[t.Type[SignalType], str],
        config: t.Optional[iface.BankContentConfig] = None,
    ) -> int:
        raise NotImplementedError

    def bank_remove_content(self, bank_name: str, content_id: int) -> int:
        raise NotImplementedError

    def get_current_index_build_target(
        self, signal_type: t.Type[SignalType]
    ) -> iface.SignalTypeIndexBuildCheckpoint:
        raise NotImplementedError

    def bank_yield_content(
        self,
        signal_type: t.Optional[t.Type[SignalType]] = None,
        batch_size: int = 100,
    ) -> t.Iterator[iface.BankContentIterationItem]:
        raise NotImplementedError

    def update_collab(self, collab: collab_config.CollaborationConfigBase) -> None:
        """Create or update a collaboration at its configured path."""
        assert collab.api, "didn't set API?"
        path = self.path_for_collab_config(collab)
        dataclass_json.dataclass_dump_file(path, collab)
        self._cache = None

    def delete_collab(self, collab: collab_config.CollaborationConfigBase) -> None:
        """Delete a collaboration at its configured path."""
        self.path_for_collab_config(collab).unlink(missing_ok=True)
        self._cache = None
