# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
from unittest.mock import patch, MagicMock
import pytest
from flask import Flask
from sqlalchemy import select, and_, event, text

from threatexchange.exchanges.signal_exchange_api import TSignalExchangeAPICls
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.exchanges.impl.fb_threatexchange_api import (
    FBThreatExchangeSignalExchangeAPI,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.signal_type.signal_base import TrivialSignalTypeIndex
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.md5 import VideoMD5Signal

from OpenMediaMatch.blueprints.matching import _SignalIndexInMemoryCache
from OpenMediaMatch.persistence import get_storage
from OpenMediaMatch.storage.interface import IFlaskUnifiedStore
from OpenMediaMatch.storage.postgres import database
from OpenMediaMatch.storage.postgres.impl import DefaultOMMStore
from threatexchange.storage.interfaces import SignalTypeIndexBuildCheckpoint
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
        ).commit_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    )
    database.db.session.commit()
    database.db.session.query()
    db_record = database.db.session.execute(
        select(database.SignalIndex).where(database.SignalIndex.signal_type == "test")
    ).scalar_one()

    deserialized_index = t.cast(
        TrivialSignalTypeIndex, db_record.load_signal_index(database.db.session())
    )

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
        ).commit_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    )
    database.db.session.commit()
    db_record = database.db.session.execute(
        select(database.SignalIndex).where(database.SignalIndex.signal_type == "test")
    ).scalar_one()
    initial_time = db_record.updated_at

    content = [("a", 1), ("a", 2), ("b", 3), ("c", 4), ("d", 5)]
    index = TrivialSignalTypeIndex.build(content)

    # Update index to trigger time change
    db_record.commit_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    db_record = database.db.session.execute(
        select(database.SignalIndex).where(database.SignalIndex.signal_type == "test")
    ).scalar_one()

    deserialized_index = t.cast(
        TrivialSignalTypeIndex, db_record.load_signal_index(database.db.session())
    )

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
    ).commit_signal_index(index, SignalTypeIndexBuildCheckpoint.get_empty())
    database.db.session.add(record)
    database.db.session.commit()
    return database.db.session.execute(
        select(database.SignalIndex).where(
            database.SignalIndex.signal_type == "read_replica_test"
        )
    ).scalar_one()


def test_load_signal_index_uses_read_engine(app: Flask) -> None:
    store = get_storage()
    store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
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
        assert store.get_signal_type_index(VideoMD5Signal) is not None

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


def test_index_replaced_after_checkpoint(app: Flask) -> None:
    """The new index must not be stored with the old checkpoint."""
    store = get_storage()
    store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    get_checkpoint = store.get_last_index_build_checkpoint

    def replace_after(signal_type):
        checkpoint = get_checkpoint(signal_type)
        store.store_signal_type_index(signal_type, _NEW_INDEX, _NEW_CHECKPOINT)
        return checkpoint

    with patch.object(store, "get_last_index_build_checkpoint", replace_after):
        cache.reload_if_needed(store)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)

    # Nothing has changed since then, so it isn't loaded again
    current = cache.index
    cache.reload_if_needed(store)
    assert cache.index is current


def test_index_replaced_before_open(app: Flask) -> None:
    """The old lobj must stay readable for a matcher that already has its ID."""
    store = get_storage()
    store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    load_signal_index = database.SignalIndex.load_signal_index

    def replace_before(*args):
        store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
        return load_signal_index(*args)

    with patch.object(database.SignalIndex, "load_signal_index", replace_before):
        cache.reload_if_needed(store)
    _assert_cached(cache, _OLD_INDEX, _OLD_CHECKPOINT)

    cache.reload_if_needed(store)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)


def test_index_replaced_during_first_refresh(app: Flask) -> None:
    """A matcher must not start with an empty index because of a rebuild."""
    store = get_storage()
    store.store_signal_type_index(VideoMD5Signal, _OLD_INDEX, _OLD_CHECKPOINT)
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    read_engine = database.db.engines["read"]

    def replace_before_query(*args):
        store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)

    event.listen(read_engine, "before_cursor_execute", replace_before_query)
    try:
        cache.reload_if_needed(store)
    finally:
        event.remove(read_engine, "before_cursor_execute", replace_before_query)
    _assert_cached(cache, _NEW_INDEX, _NEW_CHECKPOINT)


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
    lobj_count = text("SELECT count(1) FROM pg_largeobject_metadata")
    expected = database.db.session.execute(lobj_count).scalar_one()

    @event.listens_for(database.db.session(), "before_commit", once=True)
    def interrupt(session):
        raise RuntimeError("interrupted build")

    with pytest.raises(RuntimeError, match="interrupted build"):
        store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
    database.db.session.rollback()

    assert store.get_last_index_build_checkpoint(VideoMD5Signal) == _OLD_CHECKPOINT
    loaded = store.get_signal_type_index(VideoMD5Signal)
    assert t.cast(TrivialSignalTypeIndex, loaded).state == _OLD_INDEX.state
    assert database.db.session.execute(lobj_count).scalar_one() == expected

    store.store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
    assert database.db.session.execute(lobj_count).scalar_one() == expected


def test_custom_store_with_own_index(app: Flask) -> None:
    """Existing stores only have the two older getters, and must keep working."""
    new_method = "get_signal_type_index_with_checkpoint"
    assert new_method not in IFlaskUnifiedStore.__abstractmethods__

    class CustomStore(DefaultOMMStore):  # type: ignore[misc]
        index, checkpoint = _OLD_INDEX, _OLD_CHECKPOINT

        def get_last_index_build_checkpoint(self, signal_type):
            return self.checkpoint

        def get_signal_type_index(self, signal_type):
            # Overrides can still call the original
            super().get_signal_type_index(signal_type)
            index = self.index
            # A rebuild replaces the index right after it's read
            self.index, self.checkpoint = _NEW_INDEX, _NEW_CHECKPOINT
            return index

    # The index in the default storage must not be used instead
    get_storage().store_signal_type_index(VideoMD5Signal, _NEW_INDEX, _NEW_CHECKPOINT)
    store = CustomStore()
    cache = _SignalIndexInMemoryCache.get_initial(VideoMD5Signal, 65)
    cache.reload_if_needed(store)
    _assert_cached(cache, _OLD_INDEX, _OLD_CHECKPOINT)

    cache.reload_if_needed(store)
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
