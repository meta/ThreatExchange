# Copyright (c) Meta Platforms, Inc. and affiliates.

"""File-backed storage for indices of bank content."""

import json
import logging
import pathlib
import typing as t
from collections.abc import Iterable
from dataclasses import asdict

from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import (
    ISignalTypeIndexStore,
    SignalTypeIndexBuildCheckpoint,
)


class FileSignalTypeIndexStore(ISignalTypeIndexStore):
    """
    Stores one file per signal type: its index of bank content ids.

    The first line of a file is the build checkpoint as JSON, and the rest is
    the serialized index. Loaded indices are cached.
    """

    # CliIndexStore keeps its indices in the same directory, as .index files
    FILE_EXTENSION = ".index2"

    def __init__(self, index_dir: pathlib.Path) -> None:
        self.dir = index_dir
        self._cache: dict[type[SignalType], SignalTypeIndex[int]] = {}

    def _index_file(self, signal_type: type[SignalType]) -> pathlib.Path:
        return self.dir / f"{signal_type.get_name()}{self.FILE_EXTENSION}"

    def get_signal_type_index(
        self, signal_type: type[SignalType]
    ) -> t.Optional[SignalTypeIndex[int]]:
        if signal_type not in self._cache:
            path = self._index_file(signal_type)
            if not path.exists():
                return None
            with path.open("rb") as fin:
                fin.readline()  # The checkpoint
                self._cache[signal_type] = signal_type.get_index_cls().deserialize(fin)
        return self._cache[signal_type]

    def store_signal_type_index(
        self,
        signal_type: type[SignalType],
        index: SignalTypeIndex,
        checkpoint: SignalTypeIndexBuildCheckpoint,
    ) -> None:
        self._cache.pop(signal_type, None)
        with self._index_file(signal_type).open("wb") as fout:
            fout.write(json.dumps(asdict(checkpoint)).encode() + b"\n")
            index.serialize(fout)

    def get_last_index_build_checkpoint(
        self, signal_type: type[SignalType]
    ) -> t.Optional[SignalTypeIndexBuildCheckpoint]:
        path = self._index_file(signal_type)
        if not path.exists():
            return None
        with path.open("rb") as fin:
            return SignalTypeIndexBuildCheckpoint(**json.loads(fin.readline()))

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
