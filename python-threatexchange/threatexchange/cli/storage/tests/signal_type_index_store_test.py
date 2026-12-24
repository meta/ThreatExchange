# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle
from pathlib import Path

import pytest

from threatexchange.cli.storage.deprecated.legacy_index_store import CliIndexStore
from threatexchange.cli.storage.signal_type_index_store import FileSignalTypeIndexStore
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import (
    BankContentIterationItem,
    SignalTypeIndexBuildCheckpoint,
)

_CHECKPOINT = SignalTypeIndexBuildCheckpoint(1700000000, 7, 1)


def test_store_and_load(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    assert store.get_signal_type_index(PdqSignal) is None
    assert store.get_last_index_build_checkpoint(PdqSignal) is None

    pdq = PdqSignal.get_examples()[0]
    store.store_signal_type_index(
        PdqSignal, PdqSignal.get_index_cls().build([(pdq, 7)]), _CHECKPOINT
    )
    assert (tmp_path / "pdq.index2").exists()
    for s in (store, FileSignalTypeIndexStore(tmp_path)):
        index = s.get_signal_type_index(PdqSignal)
        assert index is not None
        assert [m.metadata for m in index.query(pdq)] == [7]
        assert s.get_signal_type_index(PdqSignal) is index  # Cached
        assert s.get_last_index_build_checkpoint(PdqSignal) == _CHECKPOINT

    # Storing again replaces the cached index
    store.store_signal_type_index(
        PdqSignal, PdqSignal.get_index_cls().build([(pdq, 8)]), _CHECKPOINT
    )
    index = store.get_signal_type_index(PdqSignal)
    assert index is not None
    assert [m.metadata for m in index.query(pdq)] == [8]


def test_missing_index_is_cached(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    assert store.get_signal_type_index(URLSignal) is None
    index = URLSignal.get_index_cls().build([("a.com", 1)])
    FileSignalTypeIndexStore(tmp_path).store_signal_type_index(
        URLSignal, index, _CHECKPOINT
    )
    # Not looked up on disk again
    assert store.get_signal_type_index(URLSignal) is None
    # Storing through the same store replaces the cached miss
    store.store_signal_type_index(URLSignal, index, _CHECKPOINT)
    assert store.get_signal_type_index(URLSignal) is not None


def test_separate_from_cli_index_store(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    old_store = CliIndexStore(tmp_path)
    index = URLSignal.get_index_cls().build([("a.com", 1)])
    old_store.store(URLSignal, index)
    assert store.get_signal_type_index(URLSignal) is None
    store.store_signal_type_index(URLSignal, index, _CHECKPOINT)
    assert len(old_store.list()) == 1

    old_store.clear()
    assert store.get_signal_type_index(URLSignal) is not None
    old_store.store(URLSignal, index)
    store.clear()
    assert store.get_signal_type_index(URLSignal) is None
    assert old_store.load(URLSignal) is not None


def _item(
    signal: str, content_id: int, ts: int = 1700000000
) -> BankContentIterationItem:
    return BankContentIterationItem(URLSignal.get_name(), signal, content_id, ts)


def test_add_bank_content(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    store.add_bank_content(URLSignal, [])
    assert store.get_signal_type_index(URLSignal) is None

    # No index yet
    store.add_bank_content(URLSignal, [_item("a.com", 3)])
    assert store.get_last_index_build_checkpoint(
        URLSignal
    ) == SignalTypeIndexBuildCheckpoint(1700000000, 3, 1)

    # Added to the loaded index, and stored
    FileSignalTypeIndexStore(tmp_path).add_bank_content(
        URLSignal, [_item("a.com", 8, 1700000005), _item("b.com", 9, 1700000005)]
    )
    for s in (store, FileSignalTypeIndexStore(tmp_path)):
        s._cache.clear()
        index = s.get_signal_type_index(URLSignal)
        assert index is not None
        assert sorted(m.metadata for m in index.query("a.com")) == [3, 8]
        assert [m.metadata for m in index.query("b.com")] == [9]
        assert s.get_last_index_build_checkpoint(
            URLSignal
        ) == SignalTypeIndexBuildCheckpoint(1700000005, 9, 3)


def test_add_bank_content_uses_cache(tmp_path: Path) -> None:
    """What was added is cached, so it isn't loaded again"""
    store = FileSignalTypeIndexStore(tmp_path)
    store.add_bank_content(URLSignal, [_item("a.com", 1)])
    index = store.get_signal_type_index(URLSignal)
    store.add_bank_content(URLSignal, [_item("b.com", 2)])
    assert store.get_signal_type_index(URLSignal) is index


def test_failed_add_keeps_stored_index(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    pdq = PdqSignal.get_examples()[0]
    store.add_bank_content(
        PdqSignal,
        [BankContentIterationItem(PdqSignal.get_name(), pdq, 1, 1700000000)],
    )
    bad = BankContentIterationItem(PdqSignal.get_name(), "nothex", 2, 1700000000)
    with pytest.raises(Exception):
        store.add_bank_content(PdqSignal, [bad])
    index = store.get_signal_type_index(PdqSignal)
    assert index is not None
    assert [m.metadata for m in index.query(pdq)] == [1]
    assert store.get_last_index_build_checkpoint(PdqSignal) == (
        SignalTypeIndexBuildCheckpoint(1700000000, 1, 1)
    )


def test_interrupted_store_keeps_old_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    store.add_bank_content(URLSignal, [_item("a.com", 1)])

    def fail(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(pickle, "dump", fail)
    with pytest.raises(KeyboardInterrupt):
        store.add_bank_content(URLSignal, [_item("b.com", 2)])
    monkeypatch.undo()
    reloaded = FileSignalTypeIndexStore(tmp_path)
    assert reloaded.get_last_index_build_checkpoint(URLSignal) == (
        SignalTypeIndexBuildCheckpoint(1700000000, 1, 1)
    )
    assert not reloaded.is_empty()
