# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
from unittest.mock import patch, MagicMock
import pytest
from flask import Flask
from sqlalchemy import select, and_, event

from threatexchange.exchanges.signal_exchange_api import TSignalExchangeAPICls
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.exchanges.impl.fb_threatexchange_api import (
    FBThreatExchangeSignalExchangeAPI,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.signal_type.signal_base import TrivialSignalTypeIndex
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.md5 import VideoMD5Signal

from OpenMediaMatch.background_tasks.development import get_apscheduler
from OpenMediaMatch.blueprints.matching import _SignalIndexInMemoryCache
from OpenMediaMatch.persistence import get_storage
from OpenMediaMatch.storage.interface import IFlaskUnifiedStore
from OpenMediaMatch.storage.postgres import database
from OpenMediaMatch.storage.postgres.impl import DefaultOMMStore
from threatexchange.storage.interfaces import (
    IUnifiedStore,
    SignalTypeIndexBuildCheckpoint,
)
from OpenMediaMatch.tests.utils import app


def test_store_collab_config(app: Flask) -> None:
    existing = (
        database.db.session.execute(select(database.ExchangeConfig)).scalars().all()
    )
    assert existing == []

    all_exchange_apis: t.List[TSignalExchangeAPICls] = [
        StaticSampleSignalExchangeAPI,  # type: ignore[list-item]
        FBThreatExchangeSignalExchangeAPI,  # type: ignore[list-item]  # another mypy corner case
    ]
    exchange_apis = {ex.get_name(): ex for ex in all_exchange_apis}

    typed_config_default = CollaborationConfigBase(
        name="BASIC",
        api=StaticSampleSignalExchangeAPI.get_name(),
        enabled=True,
    )
    extended_cls = FBThreatExchangeSignalExchangeAPI.get_config_cls()
    typed_config_extended = extended_cls(
        name="EXTENDED",
        privacy_group=1234567,
        enabled=True,
    )

    database.db.session.add(
        database.ExchangeConfig(
            import_bank=database.Bank(name="BASIC_BANK")
        ).set_typed_config(typed_config_default)
    )
    database.db.session.add(
        database.ExchangeConfig(
            import_bank=database.Bank(name="EXTENDED_BANK")
        ).set_typed_config(typed_config_extended)
    )
    database.db.session.commit()

    from_db = (
        database.db.session.execute(select(database.ExchangeConfig)).scalars().all()
    )

    assert len(from_db) == 2
    by_name = {c.name: c.as_storage_iface_cls(exchange_apis) for c in from_db}

    for config in (typed_config_default, typed_config_extended):
        assert config == by_name.get(config.name)


def test_store_index(app: Flask) -> None:
    # We use Trivial index here because it's possible to compare the contents
    # In theory, if it works for this one, it works for any of them
    content = [("a", 1), ("a", 2), ("b", 3), ("c", 4)]
    index = TrivialSignalTypeIndex.build(content)
    assert index.state == {"a": [1, 2], "b": [3], "c": [4]}

    database.db.session.add(
        database.SignalIndex(
            signal_type="test",
            updated_to_ts=12345,
            updated_to_id=5678,
            signal_count=len(content),
        ).set_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    )
    database.db.session.commit()
    database.db.session.query()
    db_record = database.db.session.execute(
        select(database.SignalIndex).where(database.SignalIndex.signal_type == "test")
    ).scalar_one()

    loaded = database.SignalIndex.load_signal_index(db_record.signal_type)
    assert loaded is not None
    deserialized_index = t.cast(TrivialSignalTypeIndex, loaded[0])

    assert index.__class__ == deserialized_index.__class__
    assert index.state == deserialized_index.state


def test_store_index_updated_at(app: Flask) -> None:
    db_record = database.db.session.execute(
        select(database.SignalIndex).where(database.SignalIndex.signal_type == "test")
    ).one_or_none()
    content = [("a", 1), ("a", 2), ("b", 3), ("c", 4)]
    index = TrivialSignalTypeIndex.build(content)

    database.db.session.add(
        database.SignalIndex(
            signal_type="test",
            updated_to_ts=1234,
            updated_to_id=5678,
            signal_count=len(content),
        ).set_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    )
    database.db.session.commit()
    db_record = database.db.session.execute(
        select(database.SignalIndex).where(database.SignalIndex.signal_type == "test")
    ).scalar_one()
    initial_time = db_record.updated_at

    content = [("a", 1), ("a", 2), ("b", 3), ("c", 4), ("d", 5)]
    index = TrivialSignalTypeIndex.build(content)

    # Update index to trigger time change
    db_record.set_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    database.db.session.commit()
    db_record = database.db.session.execute(
        select(database.SignalIndex).where(database.SignalIndex.signal_type == "test")
    ).scalar_one()

    loaded = database.SignalIndex.load_signal_index(db_record.signal_type)
    assert loaded is not None
    deserialized_index = t.cast(TrivialSignalTypeIndex, loaded[0])

    assert index.__class__ == deserialized_index.__class__
    assert index.state == deserialized_index.state
    assert initial_time != db_record.updated_at


def test_store_content(app: Flask) -> None:
    db = database.db
    sesh = db.session

    bank = database.Bank(name="TEST_STORE_CONTENT")
    sesh.add(bank)
    content = database.BankContent(bank=bank)
    sesh.add(content)
    sesh.flush()
    hash1 = database.ContentSignal(
        content_id=content.id,
        signal_type=PdqSignal.get_name(),
        signal_val=PdqSignal.get_examples()[0],
    )
    sesh.add(hash1)
    hash2 = database.ContentSignal(
        content_id=content.id,
        signal_type=VideoMD5Signal.get_name(),
        signal_val=VideoMD5Signal.get_examples()[0],
    )
    sesh.add(hash2)
    sesh.commit()

    hash1_val = sesh.execute(
        select(database.ContentSignal).where(
            and_(
                database.ContentSignal.content_id == content.id,
                database.ContentSignal.signal_type == PdqSignal.get_name(),
            )
        )
    ).scalar_one()
    assert PdqSignal.get_examples()[0] == hash1_val.signal_val


def _create_index_record() -> database.SignalIndex:
    """Helper to create and commit a SignalIndex record for testing."""
    content = [("a", 1), ("b", 2)]
    index = TrivialSignalTypeIndex.build(content)
    record = database.SignalIndex(
        signal_type="read_replica_test",
        updated_to_ts=1,
        updated_to_id=1,
        signal_count=len(content),
    ).set_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    database.db.session.add(record)
    database.db.session.commit()
    return database.db.session.execute(
        select(database.SignalIndex).where(
            database.SignalIndex.signal_type == "read_replica_test"
        )
    ).scalar_one()


def test_load_signal_index_uses_read_engine(app: Flask) -> None:
    db_record = _create_index_record()
    read_engine = database.db.engines["read"]
    write_engine = database.db.engine

    assert (
        read_engine is not write_engine
    ), "Test relies on separate read/write engine instances"

    with patch.object(
        read_engine, "raw_connection", wraps=read_engine.raw_connection
    ) as mock_read, patch.object(
        write_engine, "raw_connection", wraps=write_engine.raw_connection
    ) as mock_write:
        database.SignalIndex.load_signal_index(db_record.signal_type)

    mock_read.assert_called_once()
    mock_write.assert_not_called()


_OLD_CHECKPOINT = SignalTypeIndexBuildCheckpoint(
    last_item_timestamp=100, last_item_id=1, total_hash_count=1
)
_NEW_CHECKPOINT = SignalTypeIndexBuildCheckpoint(
    last_item_timestamp=200, last_item_id=3, total_hash_count=2
)
_OLD_INDEX = TrivialSignalTypeIndex.build([("old", 1)])
_NEW_INDEX = TrivialSignalTypeIndex.build([("new", 2), ("tail", 3)])


def _assert_cached(
    cache: _SignalIndexInMemoryCache,
    index: TrivialSignalTypeIndex[int],
    checkpoint: SignalTypeIndexBuildCheckpoint,
) -> None:
    assert cache.checkpoint == checkpoint
    assert isinstance(cache.index, TrivialSignalTypeIndex)
    assert cache.index.state == index.state


def test_load_signal_index_during_rebuild(app: Flask) -> None:
    """A reader sees the old build until the replacement commits."""
    store = get_storage()
    store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)

    @event.listens_for(database.db.session(), "before_commit")
    def load_before_commit(write_session):
        write_session.flush()
        cache.reload_if_needed(store)

    store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
    _assert_cached(cache, _OLD_INDEX, _OLD_CHECKPOINT)

    cache.reload_if_needed(store)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)


def test_index_replaced_before_open(app: Flask) -> None:
    """Replacing the object after either lookup must not mix two builds."""
    store = get_storage()
    store.store_signal_type_index(
        VideoMD5Signal,
        TrivialSignalTypeIndex.build([]),
        SignalTypeIndexBuildCheckpoint(
            last_item_timestamp=50, last_item_id=0, total_hash_count=0
        ),
    )
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    get_current = database.SignalIndex.get_current
    # The matcher looks up the checkpoint first, then the index to load
    rebuilds = iter([(_OLD_INDEX, _OLD_CHECKPOINT), (_NEW_INDEX, _NEW_CHECKPOINT)])

    def replace_after_lookup(session, signal_type):
        record = get_current(session, signal_type)
        store.store_signal_type_index(VideoMD5Signal, *next(rebuilds))
        return record

    with patch.object(database.SignalIndex, "get_current", replace_after_lookup):
        cache.reload_if_needed(store)
    _assert_cached(cache, _OLD_INDEX, _OLD_CHECKPOINT)

    cache.reload_if_needed(store)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)

    current = cache.index
    cache.reload_if_needed(store)
    assert cache.index is current


def test_failed_refresh_preserves_cache(app: Flask) -> None:
    store = get_storage()
    store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    cache.reload_if_needed(store)
    last_check = cache.last_check_ts

    store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
    with patch.object(database.SignalTypeIndex, "deserialize", side_effect=ValueError):
        with pytest.raises(ValueError):
            cache.reload_if_needed(store)

    assert cache.last_check_ts == last_check
    _assert_cached(cache, _OLD_INDEX, _OLD_CHECKPOINT)
    cache.reload_if_needed(store)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)


def test_failed_index_replacement(app: Flask) -> None:
    """Rolling back the row update must also undo the large object changes."""
    store = get_storage()
    store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)

    @event.listens_for(database.db.session(), "after_flush", once=True)
    def interrupt(session, flush_context):
        raise RuntimeError("interrupted build")

    with pytest.raises(RuntimeError, match="interrupted build"):
        store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
    database.db.session.rollback()

    assert store.get_last_index_build_checkpoint(VideoMD5Signal) == _OLD_CHECKPOINT
    loaded = store.get_signal_type_index(VideoMD5Signal)
    assert t.cast(TrivialSignalTypeIndex, loaded).state == _OLD_INDEX.state


# Stubs for only the methods that threatexchange requires. If HMA requires
# more than that, existing custom stores fail to start.
_MinimalStore = type(
    "_MinimalStore",
    (IFlaskUnifiedStore,),
    dict.fromkeys(IUnifiedStore.__abstractmethods__),
)


@pytest.fixture(params=[_MinimalStore, DefaultOMMStore])
def custom_store(app, request):
    """A store that keeps its own index and only has the original getters."""

    class CustomStore(request.param):
        index = checkpoint = None

        def store_signal_type_index(self, signal_type, index, checkpoint):
            self.index, self.checkpoint = index, checkpoint

        def get_signal_type_index(self, signal_type):
            return self.index

        def get_last_index_build_checkpoint(self, signal_type):
            return self.checkpoint

    return CustomStore()


def test_matcher_loads_from_custom_store(custom_store) -> None:
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    custom_store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    cache.reload_if_needed(custom_store)
    _assert_cached(cache, _OLD_INDEX, _OLD_CHECKPOINT)

    # An index left in the default storage must not be used instead
    get_storage().store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    custom_store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
    cache.reload_if_needed(custom_store)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)


def test_custom_store_rebuilt_during_load(
    app: Flask,
    custom_store,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Without a snapshot, skip the load instead of mixing two builds."""
    monkeypatch.setattr(get_apscheduler(), "app", app)
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    custom_store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    get_index = custom_store.get_signal_type_index

    def rebuild_before_load(signal_type):
        custom_store.store_signal_type_index(signal_type, _NEW_INDEX, _NEW_CHECKPOINT)
        return get_index(signal_type)

    with patch.object(custom_store, "get_signal_type_index", rebuild_before_load):
        cache.reload_if_needed(custom_store)
    assert not cache.is_ready
    assert cache.checkpoint == SignalTypeIndexBuildCheckpoint.get_empty()
    assert "unable to get it" in caplog.text

    cache.reload_if_needed(custom_store)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)


def test_index_lobj_exists_uses_read_session_by_default(app: Flask) -> None:
    db_record = _create_index_record()

    with patch("OpenMediaMatch.storage.postgres.database.get_read_session") as mock_get:
        mock_session = MagicMock()
        mock_session.execute.return_value.scalar_one.return_value = 1
        mock_get.return_value = mock_session

        result = db_record.index_lobj_exists()

        mock_get.assert_called_once()
        assert result is True


def test_index_lobj_exists_uses_provided_session(app: Flask) -> None:
    db_record = _create_index_record()
    mock_session = MagicMock()
    mock_session.execute.return_value.scalar_one.return_value = 1

    result = db_record.index_lobj_exists(session=mock_session)

    mock_session.execute.assert_called_once()
    assert result is True
