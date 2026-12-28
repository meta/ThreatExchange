# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
from unittest.mock import patch, MagicMock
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

from OpenMediaMatch.persistence import get_storage
from OpenMediaMatch.storage.postgres import database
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

    deserialized_index = t.cast(TrivialSignalTypeIndex, db_record.load_signal_index())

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

    deserialized_index = t.cast(TrivialSignalTypeIndex, db_record.load_signal_index())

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
        db_record.load_signal_index()

    mock_read.assert_called_once()
    mock_write.assert_not_called()


def _store_md5_index(index: TrivialSignalTypeIndex[int]) -> None:
    get_storage().store_signal_type_index(
        VideoMD5Signal, index, SignalTypeIndexBuildCheckpoint.get_empty()
    )


def test_load_signal_index_during_rebuild(app: Flask) -> None:
    """A single builder must leave a readable index on either side of commit."""
    original = TrivialSignalTypeIndex.build([("old", 1)])
    _store_md5_index(original)
    session = database.get_read_session()
    reader = session.execute(select(database.SignalIndex)).scalar_one()
    assert reader.index_lobj_exists()
    observed = []

    @event.listens_for(database.db.session(), "before_commit")
    def load_before_commit(write_session):
        index = t.cast(TrivialSignalTypeIndex, reader.load_signal_index())
        observed.append(index.state)

    replacement = TrivialSignalTypeIndex.build([("new", 2)])
    _store_md5_index(replacement)
    assert observed == [original.state]

    # The reader still has the old oid. The next load must open the new one.
    assert reader.index_lobj_exists()
    loaded = t.cast(TrivialSignalTypeIndex, reader.load_signal_index())
    assert loaded.state == replacement.state


def test_index_replaced_before_open(app: Flask) -> None:
    """The oid lookup and the open must not be separate statements."""
    _store_md5_index(TrivialSignalTypeIndex.build([("old", 1)]))
    session = database.get_read_session()
    reader = session.execute(select(database.SignalIndex)).scalar_one()
    replacement = TrivialSignalTypeIndex.build([("new", 2)])
    replaced = False

    @event.listens_for(session.connection(), "before_cursor_execute")
    def replace_before_open(conn, cursor, statement, *args):
        nonlocal replaced
        if not replaced and "lo_open" in statement:
            replaced = True
            _store_md5_index(replacement)

    loaded = t.cast(TrivialSignalTypeIndex, reader.load_signal_index())
    assert replaced
    assert loaded.state == replacement.state


def test_index_replaced_during_download(app: Flask) -> None:
    """The reader must finish the original index on the same connection."""
    payload = "x" * (2 * database._LOBJ_READ_CHUNK_BYTES)
    original = TrivialSignalTypeIndex.build([(payload, 1), ("end", 2)])
    _store_md5_index(original)
    session = database.get_read_session()
    reader = session.execute(select(database.SignalIndex)).scalar_one()
    replaced = False

    @event.listens_for(session.connection(), "after_cursor_execute")
    def replace_after_first_chunk(conn, cursor, statement, *args):
        nonlocal replaced
        if not replaced and "loread" in statement:
            _store_md5_index(TrivialSignalTypeIndex.build([("new", 3)]))
            replaced = True

    loaded = t.cast(TrivialSignalTypeIndex, reader.load_signal_index())
    assert replaced
    assert loaded.state == original.state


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
