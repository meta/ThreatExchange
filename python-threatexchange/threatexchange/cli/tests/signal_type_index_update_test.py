# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
from pathlib import Path

import pytest

from threatexchange.cli.signal_type_index_update import add_new_bank_content_to_index
from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
)
from threatexchange.cli.storage.signal_type_index_store import FileSignalTypeIndexStore
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import BankConfig

# Far apart, so neither matches the other
PDQ_A, PDQ_B = "a" * 64, "5" * 64
MD5 = "d41d8cd98f00b204e9800998ecf8427e"


class _Stores:
    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path
        self.banks = FileExchangeAndBankStore([], tmp_path)
        self.banks.bank_update(BankConfig("B", 1.0), create=True)
        self.indices = FileSignalTypeIndexStore(tmp_path)

    def update(self, signal_type: t.Type[SignalType] = PdqSignal) -> int:
        return add_new_bank_content_to_index(signal_type, self.banks, self.indices)

    def query(self, signal: str, signal_type: t.Type[SignalType] = PdqSignal) -> list:
        """Query the stored index, as a new process would"""
        store = FileSignalTypeIndexStore(self.dir)
        current = store.get_current_signal_type_index(signal_type)
        assert current is not None
        return sorted(m.metadata for m in current.index.query(signal))

    def is_current(self, signal_type: t.Type[SignalType] = PdqSignal) -> bool:
        store = FileSignalTypeIndexStore(self.dir)
        current = store.get_current_signal_type_index(signal_type)
        if current is None:
            return False
        return current.checkpoint == self.banks.get_current_index_build_target(
            signal_type
        )


@pytest.fixture
def stores(tmp_path: Path) -> _Stores:
    return _Stores(tmp_path)


def test_builds_missing_index(stores: _Stores) -> None:
    assert stores.update() == 0
    assert stores.indices.get_current_signal_type_index(PdqSignal) is None

    a = stores.banks.bank_add_content("B", {PdqSignal: PDQ_A, VideoMD5Signal: MD5})
    b = stores.banks.bank_add_content("B", {VideoMD5Signal: MD5})
    assert stores.update() == 1
    assert stores.query(PDQ_A) == [a]
    assert stores.is_current()
    # Other signal types have their own index
    assert not stores.is_current(VideoMD5Signal)
    assert stores.update(VideoMD5Signal) == 2
    assert stores.query(MD5, VideoMD5Signal) == [a, b]


def test_adds_only_new_content(stores: _Stores) -> None:
    a = stores.banks.bank_add_content("B", {PdqSignal: PDQ_A})
    stores.update()
    assert stores.update() == 0

    stores.banks.bank_add_content("B", {VideoMD5Signal: MD5})
    b = stores.banks.bank_add_content("B", {PdqSignal: PDQ_B})
    c = stores.banks.bank_add_content("B", {PdqSignal: PDQ_A})
    # As a new process would
    stores.indices = FileSignalTypeIndexStore(stores.dir)
    assert stores.update() == 2
    assert stores.query(PDQ_A) == [a, c]
    assert stores.query(PDQ_B) == [b]
    assert stores.is_current()
    assert stores.update() == 0


def test_nothing_new_isnt_stored(stores: _Stores) -> None:
    stores.banks.bank_add_content("B", {PdqSignal: PDQ_A})
    stores.update()
    pdq_file = next(stores.dir.glob("*.index2"))
    written = pdq_file.stat().st_mtime_ns
    # Moves the target, but adds nothing to the PDQ index
    stores.banks.bank_add_content("B", {VideoMD5Signal: MD5})
    assert stores.update() == 0
    assert pdq_file.stat().st_mtime_ns == written
    assert not stores.is_current()
    b = stores.banks.bank_add_content("B", {PdqSignal: PDQ_B})
    assert stores.update() == 1
    assert stores.query(PDQ_B) == [b]
