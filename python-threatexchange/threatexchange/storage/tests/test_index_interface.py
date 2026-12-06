# Copyright (c) Meta Platforms, Inc. and affiliates.

import abc
from collections.abc import Sequence
from typing import (
    TYPE_CHECKING,
    Generic,
    TypeVar,
    assert_type,
    get_args,
    get_origin,
    get_type_hints,
)

from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.signal_type.index import IndexMatch, SignalTypeIndex
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.storage import interfaces, local_dbm

_IndexPayload = list[tuple[str, FetchedSignalMetadata]]
_T = TypeVar("_T")


def test_index_interface_identities() -> None:
    assert isinstance(interfaces.ISignalTypeIndexStore, abc.ABCMeta)
    assert isinstance(interfaces.IUnifiedStore, abc.ABCMeta)
    assert issubclass(interfaces.IUnifiedStore, interfaces.ISignalTypeIndexStore)
    assert issubclass(local_dbm.DBMStore, interfaces.IUnifiedStore)
    assert Generic not in interfaces.ISignalTypeIndexStore.__mro__
    assert Generic not in interfaces.IUnifiedStore.__mro__


def test_legacy_generic_subclasses() -> None:
    class GenericFirst(Generic[_T], interfaces.IUnifiedStore):
        pass

    class StoreFirst(interfaces.IUnifiedStore, Generic[_T]):
        pass

    assert get_origin(GenericFirst[int]) is GenericFirst
    assert get_origin(StoreFirst[int]) is StoreFirst


def _cli_index_reader(store: "interfaces.IUnifiedStore[_IndexPayload, None]") -> None:
    pass


def test_index_specialization_resolves_at_runtime() -> None:
    store_hint = get_type_hints(_cli_index_reader)["store"]
    assert get_origin(store_hint) is interfaces.IUnifiedStore
    assert get_args(store_hint)[0] == _IndexPayload
    assert get_args(store_hint)[1] in (None, type(None))

    class Specialized(interfaces.ISignalTypeIndexStore[_IndexPayload, None]):
        pass

    assert Specialized.__bases__ == (interfaces.ISignalTypeIndexStore,)
    assert isinstance(Specialized, abc.ABCMeta)


if TYPE_CHECKING:

    def _check_dbm_defaults(store: local_dbm.DBMStore) -> None:
        unified: interfaces.IUnifiedStore = store
        index_store: interfaces.ISignalTypeIndexStore = unified
        index = index_store.get_signal_type_index(RawTextSignal)
        assert_type(index, SignalTypeIndex[int] | None)
        checkpoint = index_store.get_last_index_build_checkpoint(RawTextSignal)
        assert_type(checkpoint, interfaces.SignalTypeIndexBuildCheckpoint | None)
        if index is not None and checkpoint is not None:
            assert_type(index.query("sample"), Sequence[IndexMatch[int]])
            index_store.store_signal_type_index(RawTextSignal, index, checkpoint)

    def _check_cli_specialization(
        store: interfaces.IUnifiedStore[_IndexPayload, None],
        index: SignalTypeIndex[_IndexPayload],
    ) -> None:
        index_store: interfaces.ISignalTypeIndexStore[_IndexPayload, None] = store
        index_store.store_signal_type_index(RawTextSignal, index, None)
        assert_type(
            index_store.get_signal_type_index(RawTextSignal),
            SignalTypeIndex[_IndexPayload] | None,
        )
        assert_type(index_store.get_last_index_build_checkpoint(RawTextSignal), None)
