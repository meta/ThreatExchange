# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle
from pathlib import Path

import pytest

from threatexchange.cli.storage.deprecated.legacy_index_store import CliIndexStore
from threatexchange.cli.storage.signal_type_index_store import FileSignalTypeIndexStore
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import SignalTypeIndexBuildCheckpoint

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


def test_stored_index_is_cached(tmp_path: Path) -> None:
    """What was stored isn't loaded again"""
    store = FileSignalTypeIndexStore(tmp_path)
    index = URLSignal.get_index_cls().build([("a.com", 1)])
    store.store_signal_type_index(URLSignal, index, _CHECKPOINT)
    assert store.get_signal_type_index(URLSignal) is index
    assert store.get_last_index_build_checkpoint(URLSignal) == _CHECKPOINT


def test_interrupted_store_keeps_old_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    index = URLSignal.get_index_cls().build([("a.com", 1)])
    store.store_signal_type_index(URLSignal, index, _CHECKPOINT)

    def fail(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(pickle, "dump", fail)
    index.add("b.com", 2)
    with pytest.raises(KeyboardInterrupt):
        store.store_signal_type_index(
            URLSignal, index, SignalTypeIndexBuildCheckpoint(1700000000, 8, 2)
        )
    monkeypatch.undo()
    reloaded = FileSignalTypeIndexStore(tmp_path)
    assert reloaded.get_last_index_build_checkpoint(URLSignal) == _CHECKPOINT
    stored = reloaded.get_signal_type_index(URLSignal)
    assert stored is not None
    assert stored.query("b.com") == []
    assert not reloaded.is_empty()
