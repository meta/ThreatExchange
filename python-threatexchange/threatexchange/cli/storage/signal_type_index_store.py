# Copyright (c) Meta Platforms, Inc. and affiliates.

"""File-backed storage for indices of bank content."""

import logging
import os
import pathlib
import pickle
import typing as t
from collections.abc import Iterable
from dataclasses import dataclass

from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import (
    BankContentIterationItem,
    ISignalTypeIndexStore,
    SignalTypeIndexBuildCheckpoint,
)


@dataclass
class _StoredIndex:
    """The contents of an index file."""

    checkpoint: SignalTypeIndexBuildCheckpoint
    index: SignalTypeIndex[int]


class FileSignalTypeIndexStore(ISignalTypeIndexStore):
    """
    Stores one file per signal type: its index of bank content ids.

    Each file is a pickled _StoredIndex. What was loaded or stored is
    cached, including that there is no index.
    """

    # CliIndexStore keeps its indices in the same directory, as .index files
    FILE_EXTENSION = ".index2"

    def __init__(self, index_dir: pathlib.Path) -> None:
        self.dir = index_dir
        self._cache: dict[type[SignalType], t.Optional[_StoredIndex]] = {}

    def _index_file(self, signal_type: type[SignalType]) -> pathlib.Path:
        return self.dir / f"{signal_type.get_name()}{self.FILE_EXTENSION}"

    def _load(self, signal_type: type[SignalType]) -> t.Optional[_StoredIndex]:
        if signal_type not in self._cache:
            path = self._index_file(signal_type)
            stored = None
            if path.exists():
                with path.open("rb") as fin:
                    stored = pickle.load(fin)
            self._cache[signal_type] = stored
        return self._cache[signal_type]

    def is_empty(self) -> bool:
        """Whether no signal type has a stored index."""
        return not any(self.dir.glob(f"*{self.FILE_EXTENSION}"))

    def get_signal_type_index(
        self, signal_type: type[SignalType]
    ) -> t.Optional[SignalTypeIndex[int]]:
        stored = self._load(signal_type)
        return None if stored is None else stored.index

    def store_signal_type_index(
        self,
        signal_type: type[SignalType],
        index: SignalTypeIndex,
        checkpoint: SignalTypeIndexBuildCheckpoint,
    ) -> None:
        stored = _StoredIndex(checkpoint, index)
        path = self._index_file(signal_type)
        # Replaced in one step, so an interrupted write leaves the old index
        tmp = path.with_name(path.name + ".tmp")
        with tmp.open("wb") as fout:
            pickle.dump(stored, fout, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, path)
        self._cache[signal_type] = stored

    def add_bank_content(
        self,
        signal_type: type[SignalType],
        items: t.Sequence[BankContentIterationItem],
    ) -> None:
        """
        Add new bank content to the stored index, or create the index.

        The checkpoint ends up as a rebuild would leave it, since bank content
        ids only increase. This is only for content that was just added: it
        doesn't check whether the index already has it.
        """
        if not items:
            return
        stored = self._load(signal_type)
        entries = [(i.signal_val, i.bank_content_id) for i in items]
        if stored is None:
            index = signal_type.get_index_cls().build(entries)
            prev = SignalTypeIndexBuildCheckpoint.get_empty()
        else:
            # All built-in index types can add after being loaded. That's
            # cheaper than a rebuild, which reads every bank's content.
            index = stored.index
            try:
                index.add_all(entries)
            except Exception:
                # The cached index may have some of the entries
                self._cache.pop(signal_type, None)
                raise
            prev = stored.checkpoint
        self.store_signal_type_index(
            signal_type,
            index,
            SignalTypeIndexBuildCheckpoint(
                last_item_timestamp=max(
                    prev.last_item_timestamp,
                    *(i.bank_content_timestamp for i in items),
                ),
                last_item_id=max(
                    prev.last_item_id, *(i.bank_content_id for i in items)
                ),
                total_hash_count=prev.total_hash_count + len(items),
            ),
        )

    def get_last_index_build_checkpoint(
        self, signal_type: type[SignalType]
    ) -> t.Optional[SignalTypeIndexBuildCheckpoint]:
        stored = self._load(signal_type)
        return None if stored is None else stored.checkpoint

    def clear(self, only_types: t.Optional[Iterable[type[SignalType]]] = None) -> None:
        """Delete the indices of these signal types, or all of them if None."""
        self._cache.clear()
        if only_types is None:
            files = list(self.dir.glob(f"*{self.FILE_EXTENSION}"))
        else:
            files = [self._index_file(s) for s in only_types]
        for file in files:
            logging.info("Removing index %s", file)
            file.unlink(missing_ok=True)
