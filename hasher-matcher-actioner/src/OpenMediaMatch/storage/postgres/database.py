# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
SQLAlchemy backed relational data.

We are trying to make all the persistent data accessed instead
through the storage interface. However, during development, that's
slower than just slinging sql on the tables, so you may see direct
references which are meant to be reaped at some future time.
"""

import datetime
import json
import re
import logging
import tempfile
import time
import typing as t
import os

import flask
from flask import current_app
import flask_sqlalchemy
from sqlalchemy import (
    String,
    Text,
    ForeignKey,
    JSON,
    LargeBinary,
    Index,
    UniqueConstraint,
    BigInteger,
    event,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import OID
from sqlalchemy.orm import (
    Mapped,
    Session,
    mapped_column,
    DeclarativeBase,
    relationship,
    validates,
    scoped_session,
    sessionmaker,
)
from sqlalchemy.types import DateTime
from sqlalchemy.sql import func


from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges import auth
from threatexchange.exchanges.signal_exchange_api import (
    TSignalExchangeAPICls,
    SignalExchangeAPI,
    TCollabConfig,
)
from threatexchange.exchanges.fetch_state import FetchCheckpointBase
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.utils import dataclass_json

from OpenMediaMatch.utils.time_utils import duration_to_human_str
from threatexchange.storage.interfaces import (
    BankConfig,
    FetchStatus,
    SignalTypeIndexBuildCheckpoint,
    SignalExchangeAPIConfig,
)
from OpenMediaMatch.storage.interface import BankContentConfig


class Base(DeclarativeBase):
    pass


# Standard Flask-SQLAlchemy initialization
db = flask_sqlalchemy.SQLAlchemy(model_class=Base)

_read_scoped_session: t.Optional[scoped_session] = None


def init_read_replica(app: flask.Flask) -> None:
    """
    Initialize the read replica scoped session. Call after db.init_app().

    Creates a scoped session bound to the "read" engine with proper
    per-request lifecycle management.
    """
    global _read_scoped_session

    read_engine = db.engines["read"]
    _read_scoped_session = scoped_session(
        sessionmaker(bind=read_engine),
        scopefunc=db.session.registry.scopefunc,
    )

    @app.teardown_appcontext
    def cleanup_read_session(exc: t.Optional[BaseException] = None) -> None:
        if _read_scoped_session is not None:
            _read_scoped_session.remove()


def get_read_session():
    """
    Get a session bound to the read replica database.

    Use for read-only queries that can tolerate slight staleness.
    Falls back to primary session if read replica not initialized.
    """
    if _read_scoped_session is not None:
        return _read_scoped_session()
    return db.session


def get_write_session():
    """
    Get a session bound to the primary database.

    Use for all write operations and reads requiring latest data.
    """
    return db.session


def _bank_name_ok(name: str) -> bool:
    return bool(re.fullmatch("[A-Z_][A-Z0-9_]*", name))


class Bank(db.Model):  # type: ignore[name-defined]
    """
    A collection of content that has been labeled with similar labels. Basically a folder.
    Matches to the contents of this bank should be classified with those labels.
    """

    __tablename__ = "bank"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    enabled_ratio: Mapped[float] = mapped_column(default=1.0)

    content: Mapped[t.List["BankContent"]] = relationship(
        back_populates="bank", cascade="all, delete"
    )

    import_from_exchange_id: Mapped[t.Optional[int]] = mapped_column(
        ForeignKey("exchange.id", ondelete="CASCADE"),
        default=None,
        unique=True,
    )
    import_from_exchange: Mapped[t.Optional["ExchangeConfig"]] = relationship(
        foreign_keys=[import_from_exchange_id],
        single_parent=True,
    )

    def as_storage_iface_cls(self) -> BankConfig:
        return BankConfig(self.name, self.enabled_ratio)

    @classmethod
    def from_storage_iface_cls(cls, cfg: BankConfig) -> t.Self:
        return cls(name=cfg.name, enabled_ratio=cfg.matching_enabled_ratio)

    @validates("name")
    def validate_name(self, _key: str, name: str) -> str:
        if not _bank_name_ok(name):
            raise ValueError("Bank names must be UPPER_WITH_UNDERSCORE")
        return name


class BankContent(db.Model):  # type: ignore[name-defined]
    """
    A single piece of content that has been labeled.
    Due to data retention limits for harmful content, and hash sharing,
    this may no longer point to any original content, but represent the idea of a single piece of content.
    """

    __tablename__ = "bank_content"

    id: Mapped[int] = mapped_column(primary_key=True)
    bank_id: Mapped[int] = mapped_column(
        ForeignKey(Bank.id, ondelete="CASCADE"), index=True
    )
    bank: Mapped[Bank] = relationship(back_populates="content")

    imported_from_id: Mapped[t.Optional[int]] = mapped_column(
        ForeignKey("exchange_data.id", ondelete="CASCADE"),
        default=None,
        unique=True,
    )
    imported_from: Mapped[t.Optional["ExchangeData"]] = relationship(
        back_populates="bank_content",
        foreign_keys=[imported_from_id],
    )

    # Should we store the content type as well?

    disable_until_ts: Mapped[int] = mapped_column(default=BankContentConfig.ENABLED)
    original_content_uri: Mapped[t.Optional[str]]
    bank_content_metadata: Mapped[t.Optional[t.Dict[str, t.Any]]] = mapped_column(
        JSON, default=None, nullable=True
    )
    note: Mapped[t.Optional[str]] = mapped_column(String(255), default=None)

    signals: Mapped[t.List["ContentSignal"]] = relationship(
        back_populates="content", cascade="all, delete"
    )

    def set_typed_config(self, cfg: BankContentConfig) -> t.Self:
        self.disable_until_ts = cfg.disable_until_ts
        self.original_content_uri = cfg.original_media_uri
        self.bank_content_metadata = cfg.user_metadata
        self.note = cfg.note
        return self

    def as_storage_iface_cls(self) -> BankContentConfig:
        collab_metadata: dict[str, list[str]] = {}
        if self.imported_from is not None:
            collab_metadata = {
                self.imported_from.collab.name: [self.imported_from.fetch_id]
            }
        return BankContentConfig(
            self.id,
            disable_until_ts=self.disable_until_ts,
            collab_metadata=collab_metadata,
            original_media_uri=self.original_content_uri,
            bank=self.bank.as_storage_iface_cls(),
            user_metadata=self.bank_content_metadata,
            note=self.note,
        )


class ContentSignal(db.Model):  # type: ignore[name-defined]
    """
    The signals for a single piece of labeled content.
    """

    content_id: Mapped[int] = mapped_column(
        ForeignKey(BankContent.id, ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    content: Mapped[BankContent] = relationship(back_populates="signals")

    signal_type: Mapped[str] = mapped_column(primary_key=True)
    signal_val: Mapped[str] = mapped_column(Text)

    create_time: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        Index(
            "incremental_index_build_idx", "signal_type", "create_time", "content_id"
        ),
    )


class ExchangeConfig(db.Model):  # type: ignore[name-defined]
    __tablename__ = "exchange"

    id: Mapped[int] = mapped_column(primary_key=True)
    # These three fields are also in typed_config, but exposing them
    # allows for selecting them from the database layer
    name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    api_cls: Mapped[str] = mapped_column(String(255))
    retain_api_data: Mapped[bool] = mapped_column(default=False)
    fetching_enabled: Mapped[bool] = mapped_column(default=True)
    retain_data_with_unknown_signal_types: Mapped[bool] = mapped_column(default=False)
    # Someday, we want writeback columns
    # report_seen: Mapped[bool] = mapped_column(default=False)
    # report_true_positive = mapped_column(default=False)
    # report_false_positive = mapped_column(default=False)

    # This is the dacite-serialized version of the typed
    # CollaborationConfig.
    typed_config: Mapped[t.Dict[str, t.Any]] = mapped_column(JSON)

    # Credentials used only for this exchange, serialized from the API's
    # CredentialHelper dataclass. Takes precedence over ExchangeAPIConfig.
    # Deferred so that listing exchanges doesn't load secrets.
    credentials_json: Mapped[t.Optional[t.Dict[str, t.Any]]] = mapped_column(
        JSON(none_as_null=True), default=None, nullable=True, deferred=True
    )

    fetch_status: Mapped[t.Optional["ExchangeFetchStatus"]] = relationship(
        "ExchangeFetchStatus",
        back_populates="collab",
        cascade="all, delete",
        passive_deletes=True,
    )

    import_bank: Mapped[Bank] = relationship(
        "Bank",
        cascade="all, delete",
        back_populates="import_from_exchange",
        uselist=False,
    )

    def set_typed_config(self, cfg: CollaborationConfigBase) -> t.Self:
        self.name = cfg.name
        self.fetching_enabled = cfg.enabled
        self.api_cls = cfg.api
        # This foolishness is because dataclass_dump handles more types
        # than sqlalchemy JSON is willing to, so we "cast" to simple json
        as_json_str = dataclass_json.dataclass_dumps(cfg)
        self.typed_config = json.loads(as_json_str)
        return self

    def as_storage_iface_cls(
        self, exchange_types: t.Mapping[str, TSignalExchangeAPICls]
    ) -> CollaborationConfigBase:
        exchange_cls = exchange_types.get(self.api_cls)
        if exchange_cls is None:
            # If this is None, it means we either serialized it wrong, or
            # we changed which exchanges were valid between storing and
            # fetching.
            # We could throw an exception here, but maybe instead we just
            # return it stripped and let the application figure out what to do
            # with an invalid API cls.
            return CollaborationConfigBase(
                name=self.name, api=self.api_cls, enabled=self.fetching_enabled
            )
        return self.as_storage_iface_cls_typed(exchange_cls)

    def as_storage_iface_cls_typed(
        self,
        exchange_cls: t.Type[
            SignalExchangeAPI[TCollabConfig, t.Any, t.Any, t.Any, t.Any]
        ],
    ) -> TCollabConfig:
        cls = exchange_cls.get_config_cls()
        return dataclass_json.dataclass_load_dict(self.typed_config, cls)

    def as_checkpoint(
        self, exchange_types: t.Mapping[str, TSignalExchangeAPICls]
    ) -> t.Optional[FetchCheckpointBase]:
        fetch_status = self.fetch_status
        if fetch_status is None:
            return None
        api_cls = exchange_types.get(self.api_cls)
        if api_cls is None:
            return None
        return fetch_status.as_checkpoint(api_cls)

    def status_as_storage_iface_cls(
        self, exchange_types: t.Mapping[str, TSignalExchangeAPICls]
    ) -> FetchStatus:
        fetch_status = self.fetch_status
        if fetch_status is None:
            return FetchStatus.get_default()
        return fetch_status.as_storage_iface_cls()

    @validates("name")
    def validate_name(self, _key: str, name: str) -> str:
        if _bank_name_ok(name):
            return name
        raise ValueError("Collaboration names must be UPPER_WITH_UNDERSCORE")


class ExchangeFetchStatus(db.Model):  # type: ignore[name-defined]
    collab_id: Mapped[int] = mapped_column(
        ForeignKey(ExchangeConfig.id, ondelete="CASCADE"), primary_key=True
    )
    collab: Mapped["ExchangeConfig"] = relationship(
        back_populates="fetch_status",
        uselist=False,
        single_parent=True,
    )

    running_fetch_start_ts: Mapped[t.Optional[int]] = mapped_column(BigInteger)
    # I tried to make this an enum, but postgres enums malfunction with drop_all()
    last_fetch_succeeded: Mapped[t.Optional[bool]]
    last_fetch_complete_ts: Mapped[t.Optional[int]] = mapped_column(BigInteger)

    is_up_to_date: Mapped[bool] = mapped_column(default=False)

    # Storing the ts separately means we can check the timestamp without deserializing
    # the checkpoint
    checkpoint_ts: Mapped[t.Optional[int]] = mapped_column(BigInteger)
    checkpoint_json: Mapped[t.Optional[t.Dict[str, t.Any]]] = mapped_column(JSON)

    def as_checkpoint(
        self, api_cls: t.Optional[TSignalExchangeAPICls]
    ) -> t.Optional[FetchCheckpointBase]:
        if api_cls is None:
            return None
        checkpoint_json = self.checkpoint_json
        if checkpoint_json is None:
            return None
        return dataclass_json.dataclass_load_dict(
            checkpoint_json, api_cls.get_checkpoint_cls()
        )

    def set_checkpoint(self, checkpoint: FetchCheckpointBase) -> None:
        self.checkpoint_json = dataclass_json.dataclass_dump_dict(checkpoint)
        self.checkpoint_ts = checkpoint.get_progress_timestamp()

    def as_storage_iface_cls(self) -> FetchStatus:
        return FetchStatus(
            checkpoint_ts=self.checkpoint_ts,
            running_fetch_start_ts=self.running_fetch_start_ts,
            last_fetch_complete_ts=self.last_fetch_complete_ts,
            last_fetch_succeeded=self.last_fetch_succeeded,
            up_to_date=self.is_up_to_date,
            fetched_items=0,
        )


class ExchangeData(db.Model):  # type: ignore[name-defined]
    __tablename__ = "exchange_data"

    id: Mapped[int] = mapped_column(primary_key=True)
    collab_id: Mapped[int] = mapped_column(
        ForeignKey(ExchangeConfig.id, ondelete="CASCADE"), index=True
    )

    fetch_id: Mapped[str] = mapped_column(Text)
    # Making this optional allows us to store only the summary in the future,
    # but might be a premature optimization
    pickled_fetch_signal_metadata: Mapped[t.Optional[bytes]] = mapped_column(
        LargeBinary
    )
    fetched_metadata_summary: Mapped[t.List[t.Any]] = mapped_column(JSON, default=list)

    bank_content: Mapped[t.Optional[BankContent]] = relationship(
        back_populates="imported_from",
        cascade="all, delete",
        passive_deletes=True,
        uselist=False,
    )

    # Whether this has been matched by this instance of OMM
    matched: Mapped[bool] = mapped_column(default=False)
    # null = not verified; true = positive class; false = negative class
    verification_result: Mapped[t.Optional[bool]] = mapped_column(default=None)

    collab: Mapped["ExchangeConfig"] = relationship()

    __table_args__ = (UniqueConstraint("collab_id", "fetch_id"),)


# Mode for opening a large object read-only, from postgres's libpq/libpq-fs.h
_LOBJ_INV_READ = 0x40000
_LOBJ_READ_CHUNK_BYTES = 1024 * 1024


class SignalIndex(db.Model):  # type: ignore[name-defined]
    """
    Table for storing the large indices and their build status.
    """

    id: Mapped[int] = mapped_column(primary_key=True)
    signal_type: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    signal_count: Mapped[int]
    updated_to_id: Mapped[int]
    updated_to_ts: Mapped[int] = mapped_column(BigInteger)
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=db.func.now()
    )

    serialized_index_large_object_oid: Mapped[int | None] = mapped_column(OID)

    def index_lobj_exists(self, session: t.Optional[Session] = None) -> bool:
        """
        Return true if the index lobj exists and load_signal_index should work.

        In normal operation, this should always return true. However,
        we've observed in github.com/meta/ThreatExchange/issues/1673
        that some partial failure is possible. This can be used to
        detect that condition.

        Uses the read replica by default. Pass a write session when
        checking existence as part of a write operation (e.g. commit_signal_index).
        """
        if session is None:
            session = get_read_session()
        # Look up the oid again as part of the query. A new build could have
        # replaced the lobj since we read this record.
        count = session.execute(
            text(
                "SELECT count(1) FROM pg_largeobject_metadata WHERE oid = "
                "(SELECT serialized_index_large_object_oid "
                "FROM signal_index WHERE id = :id);"
            ),
            {"id": self.id},
        ).scalar_one()
        return count == 1

    def commit_signal_index(
        self, index: SignalTypeIndex[int], checkpoint: SignalTypeIndexBuildCheckpoint
    ) -> t.Self:
        self.updated_to_id = checkpoint.last_item_id
        self.updated_to_ts = checkpoint.last_item_timestamp
        self.signal_count = checkpoint.total_hash_count

        serialize_start_time = time.time()
        with tempfile.NamedTemporaryFile("wb", delete=False) as tmpfile:
            self._log("serializing index to tmpfile %s", tmpfile.name)
            index.serialize(t.cast(t.BinaryIO, tmpfile.file))
            size = tmpfile.tell()
        size_str = _human_friendly_bytesize(size)
        self._log(
            "finished writing to tmpfile, %d signals %s bytes took %s",
            self.signal_count,
            size_str,
            duration_to_human_str(time.time() - serialize_start_time),
        )

        store_start_time = time.time()
        # Deep dark magic - direct access postgres large object API
        # Use the connection of the session, so that the new lobject, the record
        # pointing to it, and the removal of the old lobject commit as one.
        # Otherwise other processes can see a record without its lobject.
        session = get_write_session()
        raw_conn = session.connection().connection
        l_obj = raw_conn.lobject(0, "wb", 0, tmpfile.name)
        self._log(
            "imported tmpfile as lobject oid %d took %s",
            l_obj.oid,
            duration_to_human_str(time.time() - store_start_time),
        )
        if self.serialized_index_large_object_oid is not None:
            # Another process could have stored an index since we read this record.
            # Get the lobject of that one, and lock the record until we commit.
            session.refresh(
                self, ["serialized_index_large_object_oid"], with_for_update=True
            )
            if self.index_lobj_exists(session=session):
                old_obj = raw_conn.lobject(self.serialized_index_large_object_oid, "n")
                self._log("deallocating old lobject %d", old_obj.oid)
                old_obj.unlink()
            else:
                self._log(
                    "old lobject %d doesn't exist? "
                    + "This might be a previous partial failure",
                    self.serialized_index_large_object_oid,
                    level=logging.WARNING,
                )

        self.serialized_index_large_object_oid = l_obj.oid
        session.add(self)
        session.commit()

        self._log(
            "commited new index, %d signals %s took %s",
            self.signal_count,
            size_str,
            duration_to_human_str(time.time() - serialize_start_time),
            level=logging.INFO,
        )

        try:
            os.unlink(tmpfile.name)
        except Exception:
            self._log(
                "failed to clean up tmpfile %s!", tmpfile.name, level=logging.ERROR
            )
        self._log("cleaned up tmpfile")

        return self

    def load_signal_index(self) -> SignalTypeIndex[int]:
        """
        Reads the serialized index from the read replica via large object API.

        A new build can replace the lobj, and delete the old one, at any time.
        Postgres lets us finish reading an lobj that we already have open, even
        if it gets deleted, so look up the oid and open the lobj in a single
        statement. Beware of anything that opens it by oid again after that,
        like export() in psycopg2. On a replica, postgres can still cancel a
        read that takes long, see max_standby_streaming_delay.
        """
        # If we were being fully proper, we would get the SignalType
        # class and use that index to compare them. However, every existing
        # index as of 10/2/2023 is using pickle, which will produce the right
        # class no matter which interface we call it on.
        # I'm sorry future debugger finding this comment.
        load_start_time = time.time()
        session = get_read_session()
        oid, lobj_fd = session.execute(
            select(
                SignalIndex.serialized_index_large_object_oid,
                func.lo_open(
                    SignalIndex.serialized_index_large_object_oid, _LOBJ_INV_READ
                ),
            ).where(SignalIndex.id == self.id)
        ).one()
        assert oid is not None

        with tempfile.NamedTemporaryFile("w+b") as tmpfile:
            self._log("importing lobject oid %d to tmpfile %s", oid, tmpfile.name)
            while chunk := session.scalar(
                select(func.loread(lobj_fd, _LOBJ_READ_CHUNK_BYTES))
            ):
                tmpfile.write(chunk)
            # End the transaction, since deserializing can take long, and a replica
            # disconnects us if we hold on to a deleted lobject for too long.
            session.connection().connection.commit()
            self._log(
                "downloading %s to tmpfile took %s",
                _human_friendly_bytesize(tmpfile.tell()),
                duration_to_human_str(time.time() - load_start_time),
            )
            tmpfile.seek(0)

            deserialize_start = time.time()
            index = t.cast(
                SignalTypeIndex[int],
                SignalTypeIndex.deserialize(t.cast(t.BinaryIO, tmpfile.file)),
            )
            self._log(
                "deserialize took %s",
                duration_to_human_str(time.time() - deserialize_start),
            )

        self._log(
            "loading signal index took %s",
            duration_to_human_str(time.time() - load_start_time),
            level=logging.INFO,
        )
        return index

    def as_checkpoint(self) -> SignalTypeIndexBuildCheckpoint:
        return SignalTypeIndexBuildCheckpoint(
            last_item_id=self.updated_to_id,
            last_item_timestamp=self.updated_to_ts,
            total_hash_count=self.signal_count,
        )

    def _log(self, msg: str, *args: t.Any, level: int = logging.DEBUG) -> None:
        current_app.logger.log(level, f"Index[%s] {msg}", self.signal_type, *args)


@event.listens_for(SignalIndex, "after_delete")
def _remove_large_object_after_delete(_, connection, signal_index: SignalIndex) -> None:
    """
    Hopefully we don't need to rely on this, but attempt to prevent orphaned large objects.
    """
    raw_connection = connection.connection
    l_obj = raw_connection.lobject(signal_index.serialized_index_large_object_oid, "n")
    l_obj.unlink()
    raw_connection.commit()


class SignalTypeOverride(db.Model):  # type: ignore[name-defined]
    """
    Stores signal types and whether they are enabled or disabled.

    By default, any type not in this database is disabled.
    """

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    enabled_ratio: Mapped[float] = mapped_column(default=1.0)


class ExchangeAPIConfig(db.Model):  # type: ignore[name-defined]
    """
    Store any per-API config we might need.
    """

    id: Mapped[int] = mapped_column(primary_key=True)
    api: Mapped[str] = mapped_column(unique=True, index=True)
    # If the credentials can't be produced at docker build time, here's a
    # backup location to store them. You'll have to modify the OMM code to
    # use them how your API expects if it's not one of the natively supported
    # Exchange types.
    # This should correspond to threatexchange.exchanges.authCredentialHelper
    # object
    default_credentials_json: Mapped[t.Dict[str, t.Any]] = mapped_column(
        JSON, default=None
    )

    def serialize_credentials(self, creds: auth.CredentialHelper | None) -> None:
        if creds is None:
            self.default_credentials_json = {}
        else:
            self.default_credentials_json = dataclass_json.dataclass_dump_dict(creds)

    def as_storage_iface_cls(
        self, api_cls: TSignalExchangeAPICls
    ) -> SignalExchangeAPIConfig:
        creds = None
        if issubclass(api_cls, auth.SignalExchangeWithAuth):
            if self.default_credentials_json:
                creds = dataclass_json.dataclass_load_dict(
                    self.default_credentials_json, api_cls.get_credential_cls()
                )
        return SignalExchangeAPIConfig(api_cls, creds)


def _human_friendly_bytesize(num: float) -> str:
    num /= 1024 * 1024
    if num < 750:
        return f"{num:.2f}MiB"
    num /= 1024
    return f"{num:.2f}GiB"
