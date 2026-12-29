# Copyright (c) Meta Platforms, Inc. and affiliates.

"""The defaults of ISignalTypeIndexStore, for stores written before 2.x.x."""

import typing as t

import pytest

from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import (
    ISignalTypeIndexStore,
    SignalIndexAndCheckpoint,
    SignalTypeIndexBuildCheckpoint,
)

_OLD = SignalTypeIndexBuildCheckpoint(100, 1, 1)
_NEW = SignalTypeIndexBuildCheckpoint(200, 2, 2)


def _index() -> SignalTypeIndex[int]:
    return VideoMD5Signal.get_index_cls().build([])


class _NoGetters(ISignalTypeIndexStore):
    """Only what is abstract."""

    index: t.Optional[SignalTypeIndex[int]] = None
    checkpoint: t.Optional[SignalTypeIndexBuildCheckpoint] = None

    def store_signal_type_index(
        self,
        signal_type: t.Type[SignalType],
        index: SignalTypeIndex,
        checkpoint: SignalTypeIndexBuildCheckpoint,
    ) -> None:
        self.index, self.checkpoint = index, checkpoint


class _DeprecatedGetters(_NoGetters):
    """A store from before get_current_signal_type_index(), like HMA's."""

    def get_signal_type_index(
        self, signal_type: t.Type[SignalType]
    ) -> t.Optional[SignalTypeIndex[int]]:
        return self.index

    def get_last_index_build_checkpoint(
        self, signal_type: t.Type[SignalType]
    ) -> t.Optional[SignalTypeIndexBuildCheckpoint]:
        return self.checkpoint


def test_default_uses_deprecated_getters() -> None:
    store = _DeprecatedGetters()
    assert store.get_current_signal_type_index(VideoMD5Signal) is None

    index = _index()
    store.store_signal_type_index(VideoMD5Signal, index, _OLD)
    current = store.get_current_signal_type_index(VideoMD5Signal)
    assert current is not None
    assert current.index is index
    assert current.checkpoint == _OLD


def test_default_needs_both_index_and_checkpoint() -> None:
    store = _DeprecatedGetters()
    store.index = _index()
    assert store.get_current_signal_type_index(VideoMD5Signal) is None
    store.index, store.checkpoint = None, _OLD
    assert store.get_current_signal_type_index(VideoMD5Signal) is None


def test_default_reloads_if_replaced_between_getters() -> None:
    """A replaced index must not look current with the old index."""
    new_index = _index()

    class ReplacedAfterFirstGetter(_DeprecatedGetters):
        def _replace(self) -> None:
            self.store_signal_type_index(VideoMD5Signal, new_index, _NEW)

        def get_signal_type_index(
            self, signal_type: t.Type[SignalType]
        ) -> t.Optional[SignalTypeIndex[int]]:
            ret = super().get_signal_type_index(signal_type)
            self._replace()
            return ret

        def get_last_index_build_checkpoint(
            self, signal_type: t.Type[SignalType]
        ) -> t.Optional[SignalTypeIndexBuildCheckpoint]:
            ret = super().get_last_index_build_checkpoint(signal_type)
            self._replace()
            return ret

    store = ReplacedAfterFirstGetter()
    store.store_signal_type_index(VideoMD5Signal, _index(), _OLD)
    current = store.get_current_signal_type_index(VideoMD5Signal)
    assert current is not None
    assert current.index is new_index
    # Not _NEW, so a caller polling for changes loads it again
    assert current.checkpoint == _OLD


def test_only_new_method_is_enough() -> None:
    current = SignalIndexAndCheckpoint(_index(), _NEW)

    class NewStore(_NoGetters):
        def get_current_signal_type_index(
            self, signal_type: t.Type[SignalType]
        ) -> t.Optional[SignalIndexAndCheckpoint]:
            return current

    store = NewStore()
    assert store.get_current_signal_type_index(VideoMD5Signal) is current
    with pytest.raises(NotImplementedError, match="NewStore.*get_current_signal"):
        store.get_signal_type_index(VideoMD5Signal)
    with pytest.raises(NotImplementedError, match="NewStore.*get_current_signal"):
        store.get_last_index_build_checkpoint(VideoMD5Signal)


def test_no_getters_raises() -> None:
    with pytest.raises(NotImplementedError, match="use get_current_signal_type_index"):
        _NoGetters().get_current_signal_type_index(VideoMD5Signal)
