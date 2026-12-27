# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Implementation of the dataset subcommands with common functionality."""

import logging
import sys
import typing as t

from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.signal_type_index_update import (
    add_new_bank_content_to_index,
)
from threatexchange.cli.storage.deprecated.legacy_migration import (
    copy_legacy_fetched_state,
)
from threatexchange.cli.storage.file_exchange_and_bank_store import record_key_to_str
from threatexchange.content_type.content_base import ContentType
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import BankContentIterationItem


class DatasetSubcommandsImpl:
    """
    Select enabled collaborations and retain each matching metadata record.
    """

    def __init__(
        self,
        only_collabs: t.Sequence[str] = (),
        only_signals: t.Sequence[t.Type[SignalType]] = (),
        only_content: t.Sequence[t.Type[ContentType]] = (),
        only_tags: t.Sequence[str] = (),
    ) -> None:
        self.only_collabs = set(only_collabs)
        self.only_signals = set(only_signals)
        self.only_content = set(only_content)
        self.only_tags = set(only_tags)

    def get_signal_types(self, settings: CLISettings) -> t.Set[t.Type[SignalType]]:
        signal_types = self.only_signals or settings.get_all_signal_types()
        if self.only_content:
            signal_types = [
                s
                for s in signal_types
                if any(c in self.only_content for c in s.get_content_types())
            ]
        return set(signal_types)

    def get_collabs(self, settings: CLISettings) -> t.List[CollaborationConfigBase]:
        settings.enter_demo_mode_if_unconfigured()
        collabs = [c for c in settings.exchanges.exchanges_get().values() if c.enabled]
        if self.only_collabs:
            collabs = [c for c in collabs if c.name in self.only_collabs]
        return collabs

    def copy_legacy_fetched_state(
        self, settings: CLISettings, collabs: t.Iterable[CollaborationConfigBase]
    ) -> None:
        """
        Copy the legacy fetched state of these collabs into the exchange store,
        if it's never had a fetch (see copy_legacy_fetched_state).

        So that, on upgrading, dataset commands see the records before the
        first fetch.
        """
        for collab in collabs:
            copy_legacy_fetched_state(
                settings.exchanges,
                settings.legacy_fetched_state.get_for_collab(collab),
                collab,
                lambda msg: print(
                    f"[{collab.api}] {collab.name} - {msg}", file=sys.stderr
                ),
            )

    def get_signals(
        self, settings: CLISettings, signal_types: t.Iterable[t.Type[SignalType]]
    ) -> t.Dict[
        t.Type[SignalType], t.Dict[str, t.List[t.Tuple[str, FetchedSignalMetadata]]]
    ]:
        """Group type => signal => (collaboration, metadata) records.

        Counts deduplicate signals, while output and index payloads retain
        collaboration multiplicity. A tag matches any opinion in a record.
        Records are read from the exchange store, in key order, so the output
        doesn't depend on how they're stored.
        """
        collabs = self.get_collabs(settings)
        self.copy_legacy_fetched_state(settings, collabs)
        api_by_name = settings.exchanges.exchange_apis_get_installed()
        records = {
            collab.name: dict(
                sorted(
                    settings.exchange_yield_data(collab.name),
                    key=lambda item: record_key_to_str(item[0]),
                )
            )
            for collab in collabs
        }
        by_type = {}
        for s_type in signal_types:
            by_signal: t.Dict[str, t.List[t.Tuple[str, FetchedSignalMetadata]]] = {}
            for collab in collabs:
                signals = (
                    api_by_name[collab.api]
                    .naive_convert_to_signal_type(
                        [s_type], collab, records[collab.name]
                    )
                    .get(s_type, {})
                )
                for signal, record in signals.items():
                    if self.only_tags and not any(
                        self.only_tags.intersection(opinion.tags)
                        for opinion in record.get_as_opinions()
                    ):
                        continue
                    by_signal.setdefault(signal, []).append((collab.name, record))
            by_type[s_type] = by_signal
        return by_type

    def clear(self, settings: CLISettings) -> None:
        """Clear selected indexes, or all indexes when no type is selected.

        Fetched data and checkpoints are untouched, even when no state exists.
        Collaboration/tag filters do not change which index files are selected.
        """
        only_signals = None
        if self.only_signals or self.only_content:
            only_signals = self.get_signal_types(settings)
        settings.legacy_index.clear(only_signals)
        settings.indices.clear(only_signals)

    def rebuild(self, settings: CLISettings, incremental: bool = False) -> None:
        """
        Rebuild the bank content indices of the selected types.

        First, records fetched by earlier versions are copied into the exchange
        store (see copy_legacy_fetched_state), which makes their bank content.
        Then, once the indices are built, the legacy indices of these types are
        deleted, so `tx match` reads the bank content indices from then on.

        If incremental, the indices only get the content added since they
        were built.
        """
        if self.only_collabs or self.only_tags:
            raise CommandError.user(
                "Indices can't be limited to some collaborations or tags: "
                "they hold every bank, and matching skips disabled collaborations"
            )
        signal_types = self.get_signal_types(settings)
        self.copy_legacy_fetched_state(settings, self.get_collabs(settings))
        if incremental:
            for s_type in signal_types:
                added = add_new_bank_content_to_index(
                    s_type, settings.banks, settings.indices
                )
                logging.info(
                    "Added %d signals to the bank index for %s",
                    added,
                    s_type.get_name(),
                )
        else:
            self._rebuild_bank_indices(settings, signal_types)
        # Only after every index is built, so if that fails, match still has
        # what it had
        settings.legacy_index.clear(signal_types)

    def _rebuild_bank_indices(
        self, settings: CLISettings, signal_types: t.Iterable[t.Type[SignalType]]
    ) -> None:
        """
        Rebuild settings.indices for these types.

        These always hold the content of every bank, since matches are
        filtered by bank when querying.
        """
        # Before reading, so content added meanwhile isn't missed by the next
        # add_new_bank_content_to_index(), though it may be added twice
        targets = {
            s: settings.banks.get_current_index_build_target(s) for s in signal_types
        }
        # Read the banks once, because each pass over them is slow
        by_type: t.Dict[str, t.List[BankContentIterationItem]] = {}
        for item in settings.banks.bank_yield_content():
            by_type.setdefault(item.signal_type_name, []).append(item)
        for s_type in signal_types:
            items = by_type.get(s_type.get_name())
            if not items:
                settings.indices.clear([s_type])
                continue
            print(
                "Building index for",
                s_type.get_name(),
                f"with {len(items)} signals...",
                file=sys.stderr,
            )
            settings.indices.store_signal_type_index(
                s_type,
                s_type.get_index_cls().build(
                    (i.signal_val, i.bank_content_id) for i in items
                ),
                targets[s_type],
            )
