# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Local storage and configuration for the CLI.

The CLI and Hasher-Matcher-Actioner are roughly parallel, but this isn't a
scalable service running on AWS. Instead, we have all of our state in
a file (likely ~/.threatexchange)
"""

from dataclasses import dataclass, field
from functools import cached_property
import sqlite3
import sys
import typing as t
import pathlib

from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.exchanges.impl.stop_ncii_api import StopNCIICredentials
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPI,
    TSignalExchangeAPICls,
)
from threatexchange.content_type import content_base
from threatexchange.signal_type import signal_base
from threatexchange.interface_validation import FunctionalityMapping
from threatexchange.classifier.classifier import Classifier
from threatexchange.classifier.signal_type_match import SignalTypeMatchClassifier
from threatexchange.cli.demo_mode import (
    DEMO_COLLAB_NAME,
    is_demo_collab,
    make_demo_collab,
)
from threatexchange.cli.storage.core_iface_configs import CoreIfaceConfigs
from threatexchange.cli.storage.deprecated.legacy_fetch_store_accessor import (
    FetchStoreAccessor,
)
from threatexchange.cli.storage.deprecated.legacy_index_store import CliIndexStore
from threatexchange.cli.storage import sqlite_db
from threatexchange.cli.storage.deprecated.legacy_migration import (
    import_legacy_collab_configs,
)
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    SqliteExchangeAndBankStore,
)
from threatexchange.cli.storage.sqlite_history_store import SqliteHistoryStore
from threatexchange.cli.storage.signal_type_index_store import (
    FileSignalTypeIndexStore,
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
        signal_types: t.Iterable[t.Type[signal_base.SignalType2]] = (),
    ):
        self._dir = dir.expanduser()
        self._fetch_types = fetch_types
        self._signal_types = signal_types
        self._init_folders_if_needed()

    def _init_folders_if_needed(self):
        for d in (
            self.index_dir,
            self.fetched_state_dir,
        ):
            if not d.is_dir():
                d.mkdir(parents=True)
        cfg = self.config_file
        if not cfg.is_file():
            cfg.write_text("{}")

    @cached_property
    def db(self) -> sqlite3.Connection:
        """
        The one database that CLI stores share, opened when first used.

        Every class that needs a database should take this connection and
        create its own tables, rather than open another. That way a command's
        changes are all committed or rolled back together, and tables can
        reference each other with foreign keys.
        """
        return sqlite_db.connect(self._dir / sqlite_db.DB_FILENAME)

    @cached_property
    def exchange_and_bank_store(self) -> SqliteExchangeAndBankStore:
        store = SqliteExchangeAndBankStore(
            self.db, self._fetch_types, signal_types=self._signal_types
        )
        import_legacy_collab_configs(self.db, store, self._dir / "collab_configs")
        return store

    @cached_property
    def history_store(self) -> SqliteHistoryStore:
        return SqliteHistoryStore(self.db)

    def commit(self) -> None:
        if "db" in self.__dict__:
            self.db.commit()

    def close(self) -> None:
        """Anything not committed is rolled back"""
        if "db" in self.__dict__:
            self.db.close()

    @property
    def fetched_state_dir(self) -> pathlib.Path:
        return self._dir / "fetched"

    @property
    def index_dir(self) -> pathlib.Path:
        return self._dir / "index/"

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
        mapping: FunctionalityMapping[signal_base.SignalType2],
        cli_state: CliState,
        *,
        classifier_types: t.Sequence[t.Type[Classifier]] = (),
    ) -> None:
        self._mapping = mapping
        self._state = cli_state
        self._demo_message_printed = False
        self._config: t.Optional[CLiConfig] = None
        # Deprecated: payloads are fetched records. Being replaced by indices.
        self.legacy_index = CliIndexStore(cli_state.index_dir)
        # Payloads are bank content ids. tx match reads the legacy index of a
        # type instead, until a full rebuild deletes it.
        self.indices = FileSignalTypeIndexStore(cli_state.index_dir)
        # Deprecated: being replaced by exchanges
        self.legacy_fetched_state = FetchStoreAccessor(
            lambda: cli_state.fetched_state_dir,
            mapping.exchange.api_by_name,
        )
        self.apis = _SignalExchangeAccessor(self)
        self.core_iface_configs = CoreIfaceConfigs(
            cli_state.core_iface_configs_file,
            signal_types=mapping.signal_and_content.signal_type_by_name.values(),
            content_types=mapping.signal_and_content.content_by_name.values(),
            classifier_types=classifier_types,
        )

    def commit(self) -> None:
        """
        Commit now, rather than when the command succeeds.

        Only needed before something that can't be rolled back, like sending
        to an exchange or writing an index, or to keep progress.
        """
        self._state.commit()

    def close(self) -> None:
        """
        Close the database, discarding anything not committed.

        Call once, when done with these settings, whether or not the command
        succeeded. The CLI's main does this, so commands shouldn't. To keep
        changes, call commit() first.
        """
        self._state.close()

    @property
    def exchanges(self) -> iface.ISignalExchangeStore:
        return self._state.exchange_and_bank_store

    def exchange_yield_data(
        self, collab_name: str
    ) -> t.Iterator[t.Tuple[t.Any, FetchedSignalMetadata]]:
        """Every fetched record of a collab, with its key (CLI only)."""
        return self._state.exchange_and_bank_store.exchange_yield_data(collab_name)

    @property
    def banks(self) -> iface.IBankStore:
        return self._state.exchange_and_bank_store

    @property
    def history(self) -> iface.ISignalQueryHistoryStore:
        return self._state.history_store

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

    def get_all_signal_types(self) -> t.List[t.Type[signal_base.SignalType2]]:
        return list(self._mapping.signal_and_content.signal_type_by_name.values())

    def get_signal_type(self, name: str) -> t.Type[signal_base.SignalType2]:
        return self._mapping.signal_and_content.signal_type_by_name[name]

    def get_signal_types_for_content(
        self, content_type: t.Type[content_base.ContentType]
    ) -> t.List[t.Type[signal_base.SignalType2]]:
        return self._mapping.signal_and_content.signal_type_by_content[content_type]

    def make_classifier(self, classifier_type: t.Type[Classifier]) -> Classifier:
        """
        Create an instance of an installed classifier.

        Raises whatever the classifier does if it can't be created, for example
        because its credentials are missing.

        SignalTypeMatchClassifier has no default settings, because it matches
        against stores, so it gets the CLI's.
        """
        if classifier_type is SignalTypeMatchClassifier:
            return self.make_bank_matcher()
        return classifier_type.get_with_default_settings()

    def make_bank_matcher(self) -> SignalTypeMatchClassifier:
        """Match against the bank content indices, as every command does."""
        return SignalTypeMatchClassifier(
            self.signal_types, self.content_types, self.indices, self.banks
        )

    # Demo mode: see demo_mode.py

    def in_demo_mode(self) -> bool:
        return any(is_demo_collab(c) for c in self.exchanges.exchanges_get().values())

    def has_configured_exchanges(self) -> bool:
        """Whether the user has configured any collaboration (the demo one doesn't count)"""
        return any(
            not is_demo_collab(c) for c in self.exchanges.exchanges_get().values()
        )

    def enter_demo_mode_if_unconfigured(self) -> None:
        """
        For commands that need a collaboration: if there are none, enter
        demo mode by creating the demo one. Either way, if in demo mode, say so.
        """
        if not self.exchanges.exchanges_get():
            self.exchanges.exchange_update(make_demo_collab(), create=True)
            self._print_demo_message(
                "You haven't configured a collaboration, so entering demo mode, "
                f"with sample data in the {DEMO_COLLAB_NAME} collaboration"
            )
        elif self.in_demo_mode():
            self._print_demo_message(
                f"In demo mode, using sample data from {DEMO_COLLAB_NAME}"
            )

    def exit_demo_mode(self) -> None:
        """
        If in demo mode, leave it, by deleting the demo collaboration.

        Call this after creating a collaboration.
        """
        if not self.in_demo_mode():
            return
        print(
            f"Leaving demo mode: deleting {DEMO_COLLAB_NAME} "
            "and everything fetched and labeled for it",
            file=sys.stderr,
        )
        self.exchanges.exchange_delete(DEMO_COLLAB_NAME)

    def _print_demo_message(self, msg: str) -> None:
        if self._demo_message_printed:
            return
        self._demo_message_printed = True
        print(
            f"{msg}. Configure a collaboration with "
            "`threatexchange config collab edit` to leave it.",
            file=sys.stderr,
        )
