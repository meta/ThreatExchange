# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

from threatexchange.cli.storage.deprecated.legacy_index_store import CliIndexStore
from threatexchange.cli.storage.signal_type_index_store import FileSignalTypeIndexStore
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import SignalTypeIndexBuildCheckpoint

_CHECKPOINT = SignalTypeIndexBuildCheckpoint(1700000000, 7, 1)


def test_store_and_load(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    assert store.get_current_signal_type_index(PdqSignal) is None

    pdq = PdqSignal.get_examples()[0]
    store.store_signal_type_index(
        PdqSignal, PdqSignal.get_index_cls().build([(pdq, 7)]), _CHECKPOINT
    )
    assert (tmp_path / "pdq.index2").exists()
    for s in (store, FileSignalTypeIndexStore(tmp_path)):
        current = s.get_current_signal_type_index(PdqSignal)
        assert current is not None
        assert [m.metadata for m in current.index.query(pdq)] == [7]
        assert current.checkpoint == _CHECKPOINT
        again = s.get_current_signal_type_index(PdqSignal)
        assert again is not None and again.index is current.index  # Cached

    # Storing again replaces the cached index
    store.store_signal_type_index(
        PdqSignal, PdqSignal.get_index_cls().build([(pdq, 8)]), _CHECKPOINT
    )
    current = store.get_current_signal_type_index(PdqSignal)
    assert current is not None
    assert [m.metadata for m in current.index.query(pdq)] == [8]


def test_missing_index_is_cached(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    assert store.get_current_signal_type_index(URLSignal) is None
    index = URLSignal.get_index_cls().build([("a.com", 1)])
    FileSignalTypeIndexStore(tmp_path).store_signal_type_index(
        URLSignal, index, _CHECKPOINT
    )
    # Not looked up on disk again
    assert store.get_current_signal_type_index(URLSignal) is None
    # Storing through the same store replaces the cached miss
    store.store_signal_type_index(URLSignal, index, _CHECKPOINT)
    assert store.get_current_signal_type_index(URLSignal) is not None


def test_separate_from_cli_index_store(tmp_path: Path) -> None:
    store = FileSignalTypeIndexStore(tmp_path)
    old_store = CliIndexStore(tmp_path)
    index = URLSignal.get_index_cls().build([("a.com", 1)])
    old_store.store(URLSignal, index)
    assert store.get_current_signal_type_index(URLSignal) is None
    store.store_signal_type_index(URLSignal, index, _CHECKPOINT)
    assert len(old_store.list()) == 1

    old_store.clear()
    assert store.get_current_signal_type_index(URLSignal) is not None
    old_store.store(URLSignal, index)
    store.clear()
    assert store.get_current_signal_type_index(URLSignal) is None
    assert old_store.load(URLSignal) is not None
