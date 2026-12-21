# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Implementation of the dataset subcommands with common functionality."""

import logging
import sys
import typing as t

from threatexchange.cli.cli_config import CLISettings
from threatexchange.content_type.content_base import ContentType
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import (
    BankContentIterationItem,
    SignalTypeIndexBuildCheckpoint,
)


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

    def get_signals(
        self, settings: CLISettings, signal_types: t.Iterable[t.Type[SignalType]]
    ) -> t.Dict[
        t.Type[SignalType], t.Dict[str, t.List[t.Tuple[str, FetchedSignalMetadata]]]
    ]:
        """Group type => signal => (collaboration, metadata) records.

        Counts deduplicate signals, while output and index payloads retain
        collaboration multiplicity. A tag matches any opinion in a record.
        """
        collab_by_api: t.Dict[str, t.List[CollaborationConfigBase]] = {}
        for collab_config in self.get_collabs(settings):
            collab_by_api.setdefault(collab_config.api, []).append(collab_config)
        by_type = {}
        for s_type in signal_types:
            by_signal: t.Dict[str, t.List[t.Tuple[str, FetchedSignalMetadata]]] = {}
            for collabs_for_store in collab_by_api.values():
                store = settings.fetched_state.get_for_collab(collabs_for_store[0])
                by_collab = store.get_for_signal_type(collabs_for_store, s_type)
                for collab, signals in by_collab.items():
                    for signal, record in signals.items():
                        if self.only_tags and not any(
                            self.only_tags.intersection(opinion.tags)
                            for opinion in record.get_as_opinions()
                        ):
                            continue
                        by_signal.setdefault(signal, []).append((collab, record))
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
        settings.index.clear(only_signals)
        settings.indices.clear(only_signals)

    def rebuild(self, settings: CLISettings) -> None:
        """Rebuild selected types from fetched data; remove empty selections."""
        for s_type in self.get_signal_types(settings):
            signals = self.get_signals(settings, [s_type]).get(s_type, {})
            if not signals:
                logging.info("No signals for %s", s_type.__name__)
                settings.index.clear([s_type])
                continue
            print(
                "Building index for",
                s_type.get_name(),
                f"with {len(signals)} signals...",
                file=sys.stderr,
            )
            index = s_type.get_index_cls().build(signals.items())
            settings.index.store(s_type, index)
            print(f"Index for {s_type.get_name()} ready", file=sys.stderr)
        self._rebuild_bank_indices(settings)

    def _rebuild_bank_indices(self, settings: CLISettings) -> None:
        """
        Rebuild settings.indices for the selected types.

        These always hold the content of every bank: collaboration and tag
        filters don't apply, since matches are filtered by bank when querying.
        """
        # Read the banks once, because each pass over them is slow
        by_type: t.Dict[str, t.List[BankContentIterationItem]] = {}
        for item in settings.banks.bank_yield_content():
            by_type.setdefault(item.signal_type_name, []).append(item)
        for s_type in self.get_signal_types(settings):
            items = by_type.get(s_type.get_name())
            if not items:
                settings.indices.clear([s_type])
                continue
            logging.info(
                "Building bank index for %s with %d signals",
                s_type.get_name(),
                len(items),
            )
            last = max(
                items, key=lambda i: (i.bank_content_timestamp, i.bank_content_id)
            )
            settings.indices.store_signal_type_index(
                s_type,
                s_type.get_index_cls().build(
                    (i.signal_val, i.bank_content_id) for i in items
                ),
                SignalTypeIndexBuildCheckpoint(
                    last_item_timestamp=last.bank_content_timestamp,
                    last_item_id=last.bank_content_id,
                    total_hash_count=len(items),
                ),
            )
