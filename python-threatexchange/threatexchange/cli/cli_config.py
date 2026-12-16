# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Local storage and configuration for the CLI.

The CLI and Hasher-Matcher-Actioner are roughly parallel, but this isn't a
scalable service running on AWS. Instead, we have all of our state in
a file (likely ~/.threatexchange)
"""

from dataclasses import dataclass, field
import logging
import sys
import typing as t
import pathlib

from threatexchange.exchanges import collab_config
from threatexchange.exchanges.impl.stop_ncii_api import StopNCIICredentials
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPI,
    TSignalExchangeAPICls,
)
from threatexchange.content_type import content_base
from threatexchange.signal_type import signal_base
from threatexchange.interface_validation import FunctionalityMapping
from threatexchange.classifier.classifier import Classifier
from threatexchange.cli import bank_names
from threatexchange.cli.demo_mode import (
    DEMO_COLLAB_NAME,
    is_demo_collab,
    make_demo_collab,
)
from threatexchange.cli.cli_state import CliIndexStore
from threatexchange.cli.history_store import FileHistoryStore
from threatexchange.cli.storage.fetch_store_accessor import FetchStoreAccessor
from threatexchange.cli.storage.core_iface_configs import CoreIfaceConfigs
from threatexchange.cli.storage.file_collaboration_config_store import (
    FileCollaborationConfigStore,
)
from threatexchange.storage import interfaces as iface
from threatexchange.utils import dataclass_json

CONFIG_FILENAME = "config.json"


@dataclass
class CLiConfig:
    """A place to store misc configuration for the CLI"""

    fb_threatexchange_api_token: t.Optional[str] = None
    ncmec_credentials: t.Optional[t.Tuple[str, str]] = None
    tat_credentials: t.Optional[t.Tuple[str, str]] = None
    stop_ncii_keys: t.Optional[StopNCIICredentials] = None
    extensions: t.Set[str] = field(default_factory=set)
    # Every item needs a default for backwards compatibility


class CliState:
    """
    A wrapper around stateful information stored for the CLI.

    Everything is just in a single directory (usually ~/.threatexchange).
    """

    def __init__(
        self,
        fetch_types: t.List[t.Union[SignalExchangeAPI, t.Type[SignalExchangeAPI]]],
        dir: pathlib.Path,
        *,
        signal_types: t.Iterable[t.Type[signal_base.SignalType]] = (),
    ):
        self._dir = dir.expanduser()
        self.collab_config_store = FileCollaborationConfigStore(
            fetch_types, dir, signal_types=signal_types
        )
        self._init_folders_if_needed()

    def _init_folders_if_needed(self):
        for d in (
            self.collab_config_store.collab_dir,
            self.index_dir,
            self.fetched_state_dir,
        ):
            if not d.is_dir():
                d.mkdir(parents=True)
        cfg = self.config_file
        if not cfg.is_file():
            cfg.write_text("{}")

    @property
    def fetched_state_dir(self) -> pathlib.Path:
        return self._dir / "fetched"

    @property
    def index_dir(self) -> pathlib.Path:
        return self._dir / "index/"

    @property
    def history_file(self) -> pathlib.Path:
        return self._dir / "history.json"

    @property
    def config_file(self) -> pathlib.Path:
        return self._dir / "config.json"

    @property
    def core_iface_configs_file(self) -> pathlib.Path:
        return self._dir / "core_iface_configs.json"

    def get_persistent_config(self) -> CLiConfig:
        return dataclass_json.dataclass_load_file(
            self.config_file, CLiConfig, default=CLiConfig()
        )

    def update_persistent_config(self, config: CLiConfig):
        dataclass_json.dataclass_dump_file(self.config_file, config)


@dataclass
class _SignalExchangeAccessor:
    """Convenience wrapper for operations on the SignalExchangeAPI"""

    _parent: "CLISettings"

    def get_all(self) -> t.ValuesView[TSignalExchangeAPICls]:
        return self._parent.exchanges.exchange_apis_get_installed().values()

    def __iter__(self) -> t.Iterator[TSignalExchangeAPICls]:
        yield from self.get_all()


class CLISettings:
    """
    A God object for all miscellanious persisted state to make the CLI work.

    Passed into
    """

    def __init__(
        self,
        mapping: FunctionalityMapping,
        cli_state: CliState,
        *,
        classifier_types: t.Sequence[t.Type[Classifier]] = (),
    ) -> None:
        self._mapping = mapping
        self._state = cli_state
        self._demo_message_printed = False
        self._config: t.Optional[CLiConfig] = None
        self.index = CliIndexStore(cli_state.index_dir)
        self.fetched_state = FetchStoreAccessor(
            lambda: cli_state.fetched_state_dir,
            mapping.exchange.api_by_name,
            self.get_collabs_or_enter_demo_mode,
        )
        self.apis = _SignalExchangeAccessor(self)
        self.core_iface_configs = CoreIfaceConfigs(
            cli_state.core_iface_configs_file,
            signal_types=mapping.signal_and_content.signal_type_by_name.values(),
            content_types=mapping.signal_and_content.content_by_name.values(),
            classifier_types=classifier_types,
        )
        self.history: iface.ISignalQueryHistoryStore = FileHistoryStore(
            cli_state.history_file, 1024
        )

    @property
    def collab_config_store(self) -> FileCollaborationConfigStore:
        """The store behind exchanges and banks, for what their interfaces lack"""
        return self._state.collab_config_store

    @property
    def exchanges(self) -> iface.ISignalExchangeStore:
        return self._state.collab_config_store

    @property
    def banks(self) -> iface.IBankStore:
        return self._state.collab_config_store

    @property
    def signal_types(self) -> iface.ISignalTypeConfigStore:
        return self.core_iface_configs

    @property
    def content_types(self) -> iface.IContentTypeConfigStore:
        return self.core_iface_configs

    @property
    def classifiers(self) -> iface.IClassifierTypeConfigStore:
        return self.core_iface_configs

    def get_content_type(self, name: str) -> t.Type[content_base.ContentType]:
        """Get a content type by name."""
        return self._mapping.signal_and_content.content_by_name[name]

    def get_persistent_config(self) -> CLiConfig:
        if self._config is None:
            self._config = self._state.get_persistent_config()
        return self._config

    def set_persistent_config(self, config: CLiConfig) -> None:
        self._state.update_persistent_config(config)
        self._config = config

    def get_all_signal_types(self) -> t.List[t.Type[signal_base.SignalType]]:
        return list(self._mapping.signal_and_content.signal_type_by_name.values())

    def get_signal_type(self, name: str) -> t.Type[signal_base.SignalType]:
        return self._mapping.signal_and_content.signal_type_by_name[name]

    def get_signal_types_for_content(
        self, content_type: t.Type[content_base.ContentType]
    ) -> t.List[t.Type[signal_base.SignalType]]:
        return self._mapping.signal_and_content.signal_type_by_content[content_type]

    # Demo mode: see demo_mode.py

    def in_demo_mode(self) -> bool:
        return any(is_demo_collab(c) for c in self.exchanges.exchanges_get().values())

    def has_configured_exchanges(self) -> bool:
        """Whether the user has configured any collaboration (the demo one doesn't count)"""
        return any(
            not is_demo_collab(c) for c in self.exchanges.exchanges_get().values()
        )

    def get_collabs_or_enter_demo_mode(
        self,
    ) -> t.List[collab_config.CollaborationConfigBase]:
        """
        All collaborations, for commands that need some.

        If there are none, enters demo mode by creating the demo collaboration.
        """
        collabs = list(self.exchanges.exchanges_get().values())
        if not collabs:
            demo = make_demo_collab()
            self.exchanges.exchange_update(demo, create=True)
            self._print_demo_message(
                "You haven't configured a collaboration, so entering demo mode, "
                f"with sample data in the {DEMO_COLLAB_NAME} collaboration"
            )
            return [demo]
        if any(is_demo_collab(c) for c in collabs):
            self._print_demo_message(
                f"In demo mode, using sample data from {DEMO_COLLAB_NAME}"
            )
        return collabs

    def _print_demo_message(self, msg: str) -> None:
        if self._demo_message_printed:
            return
        self._demo_message_printed = True
        print(
            f"{msg}. Configure a collaboration with "
            "`threatexchange config collab edit` to leave it.",
            file=sys.stderr,
        )

    def create_exchange(self, cfg: collab_config.CollaborationConfigBase) -> None:
        """Create a collaboration, leaving demo mode first if needed."""
        if self.in_demo_mode():
            print(
                f"Leaving demo mode: deleting {DEMO_COLLAB_NAME} "
                "and everything fetched and labeled for it",
                file=sys.stderr,
            )
            self.delete_exchange(DEMO_COLLAB_NAME)
        self.exchanges.exchange_update(cfg, create=True)

    def delete_exchange(self, name: str) -> None:
        """
        Delete a collaboration and everything fetched for it.

        For the demo collaboration, its label banks go too, since they only
        hold sample data.
        """
        cfg = self.exchanges.exchange_get(name)
        if cfg is None:
            return
        if is_demo_collab(cfg):
            for bank in (
                bank_names.confirmed_bank_name(cfg),
                bank_names.ignore_bank_name(cfg),
            ):
                if self.banks.get_bank(bank) is not None:
                    self.banks.bank_delete(bank)
        # TODO(stage 5): remove with the legacy fetched state
        legacy_store = self.fetched_state.get_for_collab(cfg)
        if legacy_store.exists(cfg):
            logging.info("Clearing legacy fetched state for %s", name)
            legacy_store.clear(cfg)
        self.exchanges.exchange_delete(name)
