# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
from pathlib import Path

import pytest

from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
)
from threatexchange.cli.storage.signal_type_index_store import FileSignalTypeIndexStore
from threatexchange.signal_type import index
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.signal_base import SignalType, TrivialSignalTypeIndex
from threatexchange.storage.interfaces import (
    BankConfig,
    BankContentIterationItem,
    SignalTypeIndexBuildCheckpoint,
)
from threatexchange.storage.signal_type_index_update import (
    add_new_bank_content_to_index,
)

# Far apart, so neither matches the other
PDQ_A, PDQ_B = "a" * 64, "5" * 64
MD5 = "d41d8cd98f00b204e9800998ecf8427e"


class _Stores:
    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path
        self.banks = FileExchangeAndBankStore([], tmp_path)
        self.banks.bank_update(BankConfig("B", 1.0), create=True)
        self.indices = FileSignalTypeIndexStore(tmp_path)

    def add(self, signal_type: t.Type[SignalType] = PdqSignal) -> int:
        return add_new_bank_content_to_index(signal_type, self.banks, self.indices)

    def query(self, signal: str, signal_type: t.Type[SignalType] = PdqSignal) -> list:
        """Query the stored index, as a new process would"""
        idx = FileSignalTypeIndexStore(self.dir).get_signal_type_index(signal_type)
        assert idx is not None
        return sorted(m.metadata for m in idx.query(signal))

    def checkpoint(
        self, signal_type: t.Type[SignalType] = PdqSignal
    ) -> t.Optional[SignalTypeIndexBuildCheckpoint]:
        return FileSignalTypeIndexStore(self.dir).get_last_index_build_checkpoint(
            signal_type
        )


@pytest.fixture
def stores(tmp_path: Path) -> _Stores:
    return _Stores(tmp_path)


def test_builds_missing_index(stores: _Stores) -> None:
    assert stores.add() == 0
    assert stores.indices.get_signal_type_index(PdqSignal) is None

    a = stores.banks.bank_add_content("B", {PdqSignal: PDQ_A, VideoMD5Signal: MD5})
    b = stores.banks.bank_add_content("B", {VideoMD5Signal: MD5})
    assert stores.add() == 1
    assert stores.query(PDQ_A) == [a]
    checkpoint = stores.checkpoint()
    assert checkpoint is not None
    assert (checkpoint.last_item_id, checkpoint.total_hash_count) == (a, 1)
    # Other signal types have their own index
    assert stores.checkpoint(VideoMD5Signal) is None
    assert stores.add(VideoMD5Signal) == 2
    assert stores.query(MD5, VideoMD5Signal) == [a, b]


def test_adds_only_new_content(stores: _Stores) -> None:
    a = stores.banks.bank_add_content("B", {PdqSignal: PDQ_A})
    stores.add()
    index_before = stores.indices.get_signal_type_index(PdqSignal)
    assert stores.add() == 0
    assert stores.indices.get_signal_type_index(PdqSignal) is index_before

    stores.banks.bank_add_content("B", {VideoMD5Signal: MD5})
    b = stores.banks.bank_add_content("B", {PdqSignal: PDQ_B})
    c = stores.banks.bank_add_content("B", {PdqSignal: PDQ_A})
    # As a new process would
    stores.indices = FileSignalTypeIndexStore(stores.dir)
    assert stores.add() == 2
    assert stores.query(PDQ_A) == [a, c]
    assert stores.query(PDQ_B) == [b]
    checkpoint = stores.checkpoint()
    assert checkpoint is not None
    assert (checkpoint.last_item_id, checkpoint.total_hash_count) == (c, 3)
    assert stores.add() == 0


def test_bank_store_without_after_id(
    stores: _Stores, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bank store may not support after_id: then it's a full build"""
    a = stores.banks.bank_add_content("B", {PdqSignal: PDQ_A})
    stores.add()
    b = stores.banks.bank_add_content("B", {PdqSignal: PDQ_B})
    yield_content = stores.banks.bank_yield_content

    def without_after_id(
        signal_type: t.Optional[t.Type[SignalType]] = None,
        batch_size: int = 100,
        after_id: t.Optional[int] = None,
    ) -> t.Iterator[BankContentIterationItem]:
        if after_id is not None:
            raise NotImplementedError
        return yield_content(signal_type, batch_size)

    monkeypatch.setattr(stores.banks, "bank_yield_content", without_after_id)
    assert stores.add() == 2
    assert stores.query(PDQ_A) == [a]
    assert stores.query(PDQ_B) == [b]


class _NoAddIndex(TrivialSignalTypeIndex[index.T]):
    """An index type that can only be built"""

    adding_allowed = False

    @classmethod
    def build(cls, entries: t.Iterable[t.Tuple[str, index.T]]) -> "_NoAddIndex":
        cls.adding_allowed = True
        try:
            ret = cls()
            ret.add_all(entries)
        finally:
            cls.adding_allowed = False
        return ret

    def add(self, signal_str: str, entry: index.T) -> None:
        if not self.adding_allowed:
            raise NotImplementedError
        super().add(signal_str, entry)


class _NoAddMD5Signal(VideoMD5Signal):
    @classmethod
    def get_name(cls) -> str:
        return VideoMD5Signal.get_name()

    @classmethod
    def get_index_cls(cls) -> t.Type[_NoAddIndex]:
        return _NoAddIndex


def test_index_that_cant_add_is_rebuilt(stores: _Stores) -> None:
    a = stores.banks.bank_add_content("B", {VideoMD5Signal: MD5})
    assert stores.add(_NoAddMD5Signal) == 1
    b = stores.banks.bank_add_content("B", {VideoMD5Signal: MD5})
    assert stores.add(_NoAddMD5Signal) == 2
    assert stores.query(MD5, _NoAddMD5Signal) == [a, b]
    checkpoint = stores.checkpoint(_NoAddMD5Signal)
    assert checkpoint is not None
    assert (checkpoint.last_item_id, checkpoint.total_hash_count) == (b, 2)
