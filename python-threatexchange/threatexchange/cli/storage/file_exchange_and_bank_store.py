# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import asdict, dataclass, field, replace
import dbm
import json
import logging
import os
import pathlib
import tempfile
import time
import typing as t

from dacite import WrongTypeError

from threatexchange.cli import bank_names
from threatexchange.cli.storage.dbm_utils import (
    BufferedDbm,
    dbm_transaction,
    delete_dbm,
    iter_dbm_items,
)
from threatexchange.exchanges import collab_config
from threatexchange.exchanges.fetch_state import (
    FetchCheckpointBase,
    FetchedSignalMetadata,
    SignalOpinionCategory,
    TUpdateRecordKey,
)
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPI,
    TSignalExchangeAPI,
    TSignalExchangeAPICls,
)
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage import interfaces as iface
from threatexchange.utils import dataclass_json

_T = t.TypeVar("_T")

# Reserved keys in the bank content db. Content keys are decimal ids,
# so they never start with "_".
_NEXT_ID_KEY = "_next_id"
_BANKS_KEY = "_banks"

# How many fetched records to write to disk at a time
_COMMIT_BATCH_SIZE = 1000


@dataclass
class _StoredBankContent:
    """One bank content item, stored under its id in the bank content db."""

    bank: str
    signals: t.Dict[str, str]  # signal type name -> signal value
    created_ts: int  # for index build checkpoints
    disable_until_ts: int = iface.BankContentConfig.ENABLED
    collab_metadata: t.Dict[str, t.List[str]] = field(default_factory=dict)
    original_media_uri: t.Optional[str] = None


@dataclass
class _StoredBank:
    """One bank's config, stored by name under the _banks key."""

    matching_enabled_ratio: float = 1.0
    suppresses: t.Set[str] = field(default_factory=set)  # a sorted list in JSON
    # Set when deleting the bank starts, and the entry is dropped once all
    # its content is removed. A deleted bank doesn't exist, and its content
    # is ignored; creating a bank with its name finishes the delete first.
    deleted: bool = False

    def as_config(self, name: str) -> iface.BankConfig:
        return iface.BankConfig(
            name, self.matching_enabled_ratio, suppresses=self.suppresses
        )


@dataclass
class _ExchangeStatus:
    """The fetch status of one exchange, stored as JSON."""

    checkpoint: t.Optional[t.Dict[str, t.Any]] = None  # the API's checkpoint class
    checkpoint_ts: t.Optional[int] = None
    running_fetch_start_ts: t.Optional[int] = None
    last_fetch_complete_ts: t.Optional[int] = None
    last_fetch_succeeded: t.Optional[bool] = None
    up_to_date: bool = False
    # Every record a fetch commits is stamped with the current generation.
    # A fetch that starts without a checkpoint is a full refetch: it starts a
    # new generation, and once it's up to date, records it didn't see (which
    # have an older generation) are deleted.
    fetch_generation: int = 0
    full_refetch_in_progress: bool = False


@dataclass
class RecordLocalState:
    """
    What this CLI knows about a fetched record that the API doesn't.

    It's kept next to the API's record value, never inside it, so merging
    fetched updates (SignalExchangeAPI.fetch_value_merge) doesn't touch it.
    It's deleted with the record.
    """

    # Our opinion of the record, to share with the exchange (see
    # exchange_set_opinion): ON_PLATFORM for a match, or a label from
    # `tx label`. `tx match` shares matches; feedback isn't sent yet.
    opinion: t.Optional[str] = None  # a SignalOpinionCategory name
    opinion_ts: t.Optional[int] = None
    # Names of the signal types that content matched the record on
    opinion_signal_types: t.List[str] = field(default_factory=list)
    opinion_synced: bool = True
    # See _ExchangeStatus.fetch_generation
    fetch_generation: int = 0

    def set_opinion(
        self,
        opinion: SignalOpinionCategory,
        signal_types: t.Iterable[t.Type[SignalType]],
        now: int,
    ) -> bool:
        """
        Replace the opinion with this one, as not yet synced.

        If the earlier opinion was the same, its signal types are kept too,
        as they may not have been sent yet.

        ON_PLATFORM (a match) never replaces an opinion, not even an earlier
        ON_PLATFORM, so a match is shared once. Any other opinion replaces it.

        Returns whether this opinion is now stored and not yet synced.
        """
        if opinion == SignalOpinionCategory.ON_PLATFORM and self.opinion is not None:
            return self.opinion == opinion.name and not self.opinion_synced
        names = {s.get_name() for s in signal_types}
        if self.opinion == opinion.name:
            names.update(self.opinion_signal_types)
        self.opinion = opinion.name
        self.opinion_ts = now
        self.opinion_signal_types = sorted(names)
        self.opinion_synced = False
        return True


@dataclass
class _ExchangeDataRecord:
    """One fetched record of an exchange, stored under its record key."""

    value: t.Any  # The API's record class
    # The bank content made from the record, or None if it had no signals
    bank_content_id: t.Optional[int]
    local: RecordLocalState


@dataclass
class _StoredRecord:
    """How an _ExchangeDataRecord is stored: the value as its JSON dict"""

    value: t.Dict[str, t.Any]
    bank_content_id: t.Optional[int]
    local: RecordLocalState


def _dump_record(record: _ExchangeDataRecord) -> bytes:
    # dataclass_dump_dict checks that the value loads back unchanged, so a
    # record class that can't be stored as JSON fails here, not on load.
    stored = _StoredRecord(
        dataclass_json.dataclass_dump_dict(record.value),
        record.bank_content_id,
        record.local,
    )
    return dataclass_json.dataclass_dumps(stored).encode()


def _load_record(
    raw: bytes, record_cls: t.Type[FetchedSignalMetadata]
) -> _ExchangeDataRecord:
    stored = dataclass_json.dataclass_loads(raw.decode(), _StoredRecord)
    return _ExchangeDataRecord(
        value=dataclass_json.dataclass_load_dict(stored.value, record_cls),
        bank_content_id=stored.bank_content_id,
        local=stored.local,
    )


def record_key_to_str(key: t.Any) -> str:
    """
    Convert a record key from SignalExchangeAPI.fetch_iter to a stable string.

    Records are stored under this string, and it's also how bank content
    points back at its record, in BankContentConfig.collab_metadata.
    Reverse with record_key_from_str.
    """
    if isinstance(key, tuple):
        return json.dumps(list(key))
    return json.dumps(key)


def record_key_from_str(key_str: str) -> t.Any:
    """Reverse of record_key_to_str (JSON lists become tuples)."""

    def _to_tuples(val: t.Any) -> t.Any:
        if isinstance(val, list):
            return tuple(_to_tuples(v) for v in val)
        return val

    return _to_tuples(json.loads(key_str))


def _dump_uploads(uploads: iface.ExchangeUploads) -> bytes:
    # Ids are stored as strings, because JSON has no tuples
    signals = [
        replace(
            s,
            exchange_id=(
                None if s.exchange_id is None else record_key_to_str(s.exchange_id)
            ),
        )
        for s in uploads.signals
    ]
    return dataclass_json.dataclass_dumps(replace(uploads, signals=signals)).encode()


def _load_uploads(raw: bytes) -> iface.ExchangeUploads:
    ret = dataclass_json.dataclass_loads(raw.decode(), iface.ExchangeUploads)
    for s in ret.signals:
        if s.exchange_id is not None:
            s.exchange_id = record_key_from_str(t.cast(str, s.exchange_id))
    return ret


def _write_text_atomic(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", dir=path.parent, prefix=f".{path.name}.", delete=False
    ) as f:
        f.write(text)
    try:
        os.replace(f.name, path)
    except BaseException:
        os.unlink(f.name)
        raise


class FileExchangeAndBankStore(
    iface.ISignalExchangeStore,
    iface.IBankStore,
):
    """
    The CLI's exchanges and banks, stored under the CLI state directory.

    * Exchange (collaboration) configs: collab_configs/<NAME>.json
    * Fetch status and checkpoint: exchange_status/<NAME>.json
    * Fetched records: a dbm per exchange, exchange_data/<NAME>, keyed by
      record_key_to_str(record key)
    * Uploads to exchanges: a dbm per exchange, exchange_uploads/<NAME>,
      keyed by the JSON list [system, system id]
    * Bank content, for every bank: one dbm, bank_content

    Each exchange owns a bank with its name, holding one bank content item
    per fetched record with signals. Only fetching changes that content
    (though it can be disabled), and deleting the exchange deletes it.
    """

    def __init__(
        self,
        fetch_types: t.List[t.Union[SignalExchangeAPI, t.Type[SignalExchangeAPI]]],
        state_dir: pathlib.Path,
        *,
        signal_types: t.Iterable[t.Type[SignalType]] = (),
    ) -> None:
        self._dir = state_dir.expanduser()
        self._signal_types = list(signal_types)
        self._name_to_ctype = {ft.get_name(): ft.get_config_cls() for ft in fetch_types}
        self._api_by_name: t.Dict[str, TSignalExchangeAPICls] = {
            ft.get_name(): ft if isinstance(ft, type) else type(ft)
            for ft in fetch_types
        }
        self._cache: t.Optional[t.Dict[str, collab_config.CollaborationConfigBase]] = (
            None
        )

    @property
    def collab_dir(self) -> pathlib.Path:
        return self._dir / "collab_configs/"

    @property
    def bank_content_db_path(self) -> pathlib.Path:
        """Base path of the dbm holding all stored bank content (dbm may add a suffix)."""
        return self._dir / "bank_content"

    @property
    def exchange_status_dir(self) -> pathlib.Path:
        return self._dir / "exchange_status"

    @property
    def exchange_data_dir(self) -> pathlib.Path:
        return self._dir / "exchange_data"

    @property
    def exchange_uploads_dir(self) -> pathlib.Path:
        return self._dir / "exchange_uploads"

    def _status_path(self, name: str) -> pathlib.Path:
        return self.exchange_status_dir / f"{name}.json"

    def _exchange_data_path(self, name: str) -> pathlib.Path:
        """Base path of the dbm holding an exchange's records (dbm may add a suffix)"""
        return self.exchange_data_dir / name

    def _exchange_uploads_path(self, name: str) -> pathlib.Path:
        """Base path of the dbm holding an exchange's uploads (dbm may add a suffix)"""
        return self.exchange_uploads_dir / name

    def path_for_collab_config(
        self, config: collab_config.CollaborationConfigBase
    ) -> pathlib.Path:
        return self.collab_dir / f"{config.name}.json"

    def get_collab_names_without_loading(self) -> t.List[str]:
        if self._cache is not None:
            return list(self._cache)
        return [str(p) for p in self.collab_dir.glob("*.json")]

    def exchanges_get(self) -> t.Mapping[str, collab_config.CollaborationConfigBase]:
        """Load only persisted configurations using their registered API types."""
        if self._cache is None:
            ret = []
            for f in self.collab_dir.glob("*.json"):
                if not f.is_file():
                    logging.warning("Ignoring strange file in collab dir: %s", f)
                    continue
                with f.open() as fp:
                    try:
                        content = json.load(fp)
                    except json.JSONDecodeError:
                        logging.exception("Failed to parse collab config: %s", f)
                        continue
                    ctype = None
                    if isinstance(content, dict):
                        ctype = self._name_to_ctype.get(
                            content.get("api")  # type: ignore
                        )
                    if ctype is None:
                        logging.warning("Ignoring collab config of unknown type: %s", f)
                        continue
                try:
                    config = dataclass_json.dataclass_load_dict(content, ctype)
                    ret.append(config)
                except WrongTypeError:
                    logging.exception("Failed to parse collab config: %s", f)
            self._cache = {c.name: c for c in ret}
        return dict(self._cache)

    def exchange_update(
        self, cfg: collab_config.CollaborationConfigBase, *, create: bool = False
    ) -> None:
        """Create or update an exchange. Creating it also creates its bank."""
        existing = self.exchanges_get()
        exists = cfg.name in existing
        if create and exists:
            raise ValueError(f"Collaboration {cfg.name!r} already exists")
        if not create and not exists:
            raise ValueError(f"Collaboration {cfg.name!r} does not exist")
        if not create:
            self.update_collab(cfg)
            return
        if cfg.name in self._stored_bank_names():
            raise ValueError(f"A bank named {cfg.name!r} already exists")
        self._check_name_not_reserved(cfg.name)
        # Leftovers of an exchange whose config was deleted some other way
        self._status_path(cfg.name).unlink(missing_ok=True)
        delete_dbm(self._exchange_data_path(cfg.name))
        delete_dbm(self._exchange_uploads_path(cfg.name))
        self.update_collab(cfg)
        # If this fails, the next fetch commit creates the bank
        with self._open_bank_db() as db:
            self._db_ensure_bank(db, cfg.name)

    def exchange_delete(self, name: str) -> None:
        """
        Delete an exchange, with everything fetched for it, and its bank.

        This is the only way an exchange's fetched data is deleted. It's
        deleted in the reverse order it's made: the fetch status (with the
        checkpoint) first, so if this is interrupted, the next fetch starts
        over rather than resuming on top of missing records. Then the
        records, the uploads, the banks, and the config last.

        Nothing is taken back from the exchange: signals uploaded to it stay
        there, but what we know about them is deleted.

        The banks are the exchange's own and its label banks (see
        bank_names.py), so a new exchange with the same name starts clean.
        """
        cfg = self.exchange_get(name)
        if cfg is None:
            return
        self._status_path(name).unlink(missing_ok=True)
        delete_dbm(self._exchange_data_path(name))
        delete_dbm(self._exchange_uploads_path(name))
        self._delete_bank(name)
        self._delete_bank(bank_names.confirmed_bank_name(cfg))
        self._delete_bank(bank_names.ignore_bank_name(cfg))
        self.delete_collab(cfg)

    def exchange_apis_get_configs(
        self,
    ) -> t.Mapping[str, iface.SignalExchangeAPIConfig]:
        # The CLI loads credentials separately in its command context.
        return {
            name: iface.SignalExchangeAPIConfig(api_cls=api)
            for name, api in self._api_by_name.items()
        }

    def exchange_get_client(
        self, collab_config: collab_config.CollaborationConfigBase
    ) -> TSignalExchangeAPI:
        return self._api_by_name[collab_config.api].for_collab(collab_config)

    # Credentials are still loaded by the CLI's command context.
    def exchange_api_config_update(self, cfg: iface.SignalExchangeAPIConfig) -> None:
        raise NotImplementedError

    # Fetching

    def _read_status(self, name: str) -> _ExchangeStatus:
        path = self._status_path(name)
        if not path.is_file():
            return _ExchangeStatus()
        return dataclass_json.dataclass_load_file(path, _ExchangeStatus)

    def _write_status(self, name: str, status: _ExchangeStatus) -> None:
        _write_text_atomic(
            self._status_path(name), dataclass_json.dataclass_dumps(status) + "\n"
        )

    def _open_exchange_data(self, name: str) -> t.Any:
        self.exchange_data_dir.mkdir(parents=True, exist_ok=True)
        return dbm.open(str(self._exchange_data_path(name)), "c")

    def _api_cls_for(self, name: str) -> TSignalExchangeAPICls:
        """The API class of a stored exchange, or raise KeyError."""
        cfg = self.exchange_get(name)
        if cfg is None:
            raise KeyError(f"No such collaboration: {name!r}")
        api_cls = self._api_by_name.get(cfg.api)
        if api_cls is None:
            raise KeyError(f"Unknown exchange API: {cfg.api!r}")
        return api_cls

    def exchange_get_fetch_status(self, name: str) -> iface.FetchStatus:
        """The last fetch status, or a default one if never fetched."""
        status = self._read_status(name)
        fetched_items = 0
        if dbm.whichdb(str(self._exchange_data_path(name))):
            with self._open_exchange_data(name) as db:
                fetched_items = len(db)
        return iface.FetchStatus(
            checkpoint_ts=status.checkpoint_ts,
            running_fetch_start_ts=status.running_fetch_start_ts,
            last_fetch_complete_ts=status.last_fetch_complete_ts,
            last_fetch_succeeded=status.last_fetch_succeeded,
            up_to_date=status.up_to_date,
            fetched_items=fetched_items,
        )

    def exchange_get_fetch_checkpoint(
        self, name: str
    ) -> t.Optional[FetchCheckpointBase]:
        status = self._read_status(name)
        if status.checkpoint is None:
            return None
        try:
            api_cls = self._api_cls_for(name)
        except KeyError:
            return None
        return dataclass_json.dataclass_load_dict(
            status.checkpoint, api_cls.get_checkpoint_cls()
        )

    def exchange_request_full_refetch(self, name: str) -> None:
        """
        Make the next fetch start over, without a checkpoint.

        Unlike deleting the exchange, the stored records are kept until that
        fetch is up to date: then any it didn't see are deleted, as if the
        API deleted them. Records it sees keep their local state.
        """
        status = self._read_status(name)
        status.checkpoint = None
        status.checkpoint_ts = None
        status.up_to_date = False
        self._write_status(name, status)

    def exchange_start_fetch(self, collab_name: str) -> None:
        """
        Record the start of a fetch.

        A fetch without a checkpoint is a full refetch: see
        exchange_request_full_refetch.
        """
        status = self._read_status(collab_name)
        status.running_fetch_start_ts = int(time.time())
        if status.checkpoint is None and not status.full_refetch_in_progress:
            status.fetch_generation += 1
            status.full_refetch_in_progress = True
        self._write_status(collab_name, status)

    def exchange_complete_fetch(
        self, collab_name: str, *, is_up_to_date: bool, exception: bool
    ) -> None:
        """
        Record the end of a fetch.

        If it ends a full refetch that is now up to date, records it didn't
        see are deleted, with their bank content.
        """
        status = self._read_status(collab_name)
        status.running_fetch_start_ts = None
        status.last_fetch_complete_ts = int(time.time())
        status.last_fetch_succeeded = not exception
        status.up_to_date = is_up_to_date
        if status.full_refetch_in_progress and is_up_to_date and not exception:
            self._delete_records_older_than(collab_name, status.fetch_generation)
            status.full_refetch_in_progress = False
        self._write_status(collab_name, status)

    def _delete_records_older_than(self, name: str, generation: int) -> None:
        record_cls = self._api_cls_for(name).get_record_cls()
        stale = [
            key
            for key, raw in iter_dbm_items(lambda: self._open_exchange_data(name))
            if _load_record(raw, record_cls).local.fetch_generation < generation
        ]
        if not stale:
            return
        logging.info("%s: deleting %d records no longer fetched", name, len(stale))
        with self._open_bank_db() as bank_db, self._open_exchange_data(name) as db:
            for key in stale:
                raw = db.get(key)
                if raw is not None:
                    self._db_delete_record(
                        db, bank_db, name, key, _load_record(raw, record_cls)
                    )

    def _db_delete_record(
        self,
        data_db: t.Any,
        bank_db: t.Any,
        name: str,
        db_key: bytes,
        record: _ExchangeDataRecord,
    ) -> None:
        """Delete a record and its bank content (local state goes with it)."""
        if record.bank_content_id is not None:
            self._db_remove_content(bank_db, name, record.bank_content_id)
        del data_db[db_key]

    def _record_to_signals(
        self,
        api_cls: TSignalExchangeAPICls,
        collab: collab_config.CollaborationConfigBase,
        key: TUpdateRecordKey,
        val: t.Any,
    ) -> t.Dict[str, str]:
        """
        Convert one fetched record to the signals for its bank content.

        Bank content holds one signal per SignalType, so if a record has
        several signals of the same type, the lowest one is kept.
        """
        converted = api_cls.naive_convert_to_signal_type(
            self._signal_types, collab, {key: val}
        )
        ret = {}
        for st, signals in converted.items():
            if not signals:
                continue
            ordered = sorted(signals)
            if len(ordered) > 1:
                logging.warning(
                    "%s record %r has %d %s signals, only keeping one",
                    collab.name,
                    key,
                    len(ordered),
                    st.get_name(),
                )
            ret[st.get_name()] = ordered[0]
        return ret

    def _db_sync_record_content(
        self,
        bank_db: t.Any,
        bank_name: str,
        key: TUpdateRecordKey,
        content_id: t.Optional[int],
        signals: t.Dict[str, str],
        new_ids: t.Iterator[int],
        now: int,
    ) -> t.Optional[int]:
        """
        Make a record's bank content match its signals, and return its id.

        Removes the content if there are no signals, creates it if there is
        none yet, with the next of new_ids, and updates it in place (keeping
        its id) if they changed.
        """
        stored = None
        if content_id is not None:
            stored = self._db_get_content(bank_db, content_id)
        if stored is None or stored.bank != bank_name:
            stored = None
            content_id = None
        if not signals:
            if content_id is not None:
                del bank_db[str(content_id)]
            return None
        if stored is None or content_id is None:
            content_id = next(new_ids)
            # TODO(stage 6): apply the record's local opinion to disable_until_ts
            stored = _StoredBankContent(
                bank=bank_name,
                signals=signals,
                created_ts=now,
                collab_metadata={bank_name: [record_key_to_str(key)]},
            )
        elif stored.signals == signals:
            return content_id
        else:
            stored.signals = signals
            # Bump created_ts so incremental index builds see the change
            stored.created_ts = now
        bank_db[str(content_id)] = dataclass_json.dataclass_dumps(stored)
        return content_id

    def exchange_commit_fetch(
        self,
        collab: collab_config.CollaborationConfigBase,
        old_checkpoint: t.Optional[FetchCheckpointBase],
        dat: t.Dict[t.Any, t.Any],
        checkpoint: FetchCheckpointBase,
    ) -> None:
        """
        Commit fetched records and the checkpoint after them.

        Each update is merged into the stored record with the API's
        fetch_value_merge, and the exchange's bank is kept in sync: one bank
        content item per record with signals, whose collab_metadata points
        back at the record. A merge result of None deletes the record.

        Records are written in batches: see _db_commit_batch. If this fails
        partway, the records before the failure are still written, but not
        the checkpoint, so the next fetch gets them again.
        """
        api_cls = self._api_cls_for(collab.name)
        status = self._read_status(collab.name)
        now = int(time.time())
        with (
            self._open_bank_db() as bank_db,
            self._open_exchange_data(collab.name) as data_db,
        ):
            self._db_ensure_bank(bank_db, collab.name)
            updates = list(dat.items())
            for start in range(0, len(updates), _COMMIT_BATCH_SIZE):
                self._db_commit_batch(
                    bank_db,
                    data_db,
                    api_cls,
                    collab,
                    updates[start : start + _COMMIT_BATCH_SIZE],
                    status.fetch_generation,
                    now,
                )
        status.checkpoint = dataclass_json.dataclass_dump_dict(checkpoint)
        ts = checkpoint.get_progress_timestamp()
        status.checkpoint_ts = ts if ts is not None else now
        self._write_status(collab.name, status)

    def _db_commit_batch(
        self,
        bank_db: t.Any,
        data_db: t.Any,
        api_cls: TSignalExchangeAPICls,
        collab: collab_config.CollaborationConfigBase,
        updates: t.Sequence[t.Tuple[TUpdateRecordKey, t.Any]],
        fetch_generation: int,
        now: int,
    ) -> None:
        """
        Merge a batch of fetched updates, then write it all to disk at once.

        The two dbms can't be written atomically together, so the order is
        what keeps an interruption from leaving content no record points to:
        removed content goes before its record, and new content comes after
        its record. The next fetch gets the same updates again, and replaces
        any content that's missing.

        Content ids are reserved on disk first, so nothing else that adds
        content meanwhile gets the same ones, and the ids in records whose
        content is missing are never reused.
        """
        with dbm_transaction(bank_db):
            reserved = self._db_reserve_ids(bank_db, len(updates))
        ids = iter(reserved)
        bank_buf = BufferedDbm(bank_db)
        data_buf = BufferedDbm(data_db)
        try:
            for key, val in updates:
                self._db_commit_record(
                    bank_buf,
                    data_buf,
                    api_cls,
                    collab,
                    key,
                    val,
                    ids,
                    fetch_generation,
                    now,
                )
        finally:
            with dbm_transaction(bank_db):
                # Return unused ids, unless others were taken after them
                if int(bank_db[_NEXT_ID_KEY]) == reserved.stop:
                    bank_db[_NEXT_ID_KEY] = str(next(ids, reserved.stop))
                bank_buf.write_deletes()
            with dbm_transaction(data_db):
                data_buf.write_deletes()
                data_buf.write_puts()
            with dbm_transaction(bank_db):
                bank_buf.write_puts()

    def _db_commit_record(
        self,
        bank_db: BufferedDbm,
        data_db: BufferedDbm,
        api_cls: TSignalExchangeAPICls,
        collab: collab_config.CollaborationConfigBase,
        key: TUpdateRecordKey,
        val: t.Any,
        new_ids: t.Iterator[int],
        fetch_generation: int,
        now: int,
    ) -> None:
        """Merge one fetched update into its record, and sync its bank content."""
        db_key = record_key_to_str(key).encode()
        raw = data_db.get(db_key)
        existing = None if raw is None else _load_record(raw, api_cls.get_record_cls())
        merged = api_cls.fetch_value_merge(
            None if existing is None else existing.value, val
        )
        if merged is None:
            if existing is not None:
                self._db_delete_record(data_db, bank_db, collab.name, db_key, existing)
            return
        local = RecordLocalState() if existing is None else existing.local
        local.fetch_generation = fetch_generation
        content_id = self._db_sync_record_content(
            bank_db,
            collab.name,
            key,
            None if existing is None else existing.bank_content_id,
            self._record_to_signals(api_cls, collab, key, merged),
            new_ids,
            now,
        )
        data_db[db_key] = _dump_record(_ExchangeDataRecord(merged, content_id, local))

    def exchange_get_data(
        self, collab_name: str, key: TUpdateRecordKey
    ) -> FetchedSignalMetadata:
        """The stored record for a key, or raise KeyError."""
        record_cls = self._api_cls_for(collab_name).get_record_cls()
        raw = None
        if dbm.whichdb(str(self._exchange_data_path(collab_name))):
            with self._open_exchange_data(collab_name) as db:
                raw = db.get(record_key_to_str(key).encode())
        if raw is None:
            raise KeyError(f"No data for key {key!r} in collaboration {collab_name!r}")
        return _load_record(raw, record_cls).value

    def exchange_yield_data(
        self, collab_name: str
    ) -> t.Iterator[t.Tuple[TUpdateRecordKey, FetchedSignalMetadata]]:
        """
        Yield every stored record of an exchange, with its fetch_iter key.

        Not part of ISignalExchangeStore, which HMA implements too: only the
        CLI needs it, to build its legacy indices (see cli/storage/deprecated).
        The db is closed between batches, as in iter_dbm_items.
        """
        record_cls = self._api_cls_for(collab_name).get_record_cls()
        if not dbm.whichdb(str(self._exchange_data_path(collab_name))):
            return
        for key, raw in iter_dbm_items(lambda: self._open_exchange_data(collab_name)):
            yield record_key_from_str(key.decode()), _load_record(raw, record_cls).value

    def exchange_set_opinion(
        self,
        collab_name: str,
        key: TUpdateRecordKey,
        opinion: SignalOpinionCategory,
        signal_types: t.Iterable[t.Type[SignalType]],
    ) -> bool:
        """
        Store our opinion in the record's local state, as not yet synced.

        See RecordLocalState.set_opinion.
        """
        now = int(time.time())
        return bool(
            self._update_record_local(
                collab_name,
                key,
                lambda local: local.set_opinion(opinion, signal_types, now),
                missing_ok=False,
            )
        )

    def exchange_yield_unsynced_opinions(
        self, exchange_name: str, batch_size: int = 100
    ) -> t.Iterator[iface.UnsyncedOpinion]:
        """See ISignalExchangeStore. The db is closed between batches."""
        record_cls = self._api_cls_for(exchange_name).get_record_cls()
        if not dbm.whichdb(str(self._exchange_data_path(exchange_name))):
            return

        def open_db() -> t.Any:
            return self._open_exchange_data(exchange_name)

        # The keys first, then the records in batches by key: with dbm.gnu,
        # writing while iterating can skip or repeat keys (see
        # _iter_gdbm_items), and the caller marks opinions synced as it goes.
        # Only unsynced records' keys are held in memory.
        keys = [
            key
            for key, raw in iter_dbm_items(open_db, batch_size)
            if not _load_record(raw, record_cls).local.opinion_synced
        ]
        types = {s.get_name(): s for s in self._signal_types}
        for i in range(0, len(keys), max(batch_size, 1)):
            with open_db() as db:
                batch = [(k, db.get(k)) for k in keys[i : i + batch_size]]
            for key, raw in batch:
                if raw is None:  # Deleted since
                    continue
                record = _load_record(raw, record_cls)
                local = record.local
                if local.opinion is None or local.opinion_synced:
                    continue
                yield iface.UnsyncedOpinion(
                    record_key_from_str(key.decode()),
                    record.value,
                    SignalOpinionCategory[local.opinion],
                    [types[n] for n in local.opinion_signal_types if n in types],
                )

    def exchange_mark_opinion_synced(
        self,
        collab_name: str,
        key: TUpdateRecordKey,
        opinion: SignalOpinionCategory,
    ) -> None:
        """Mark the stored opinion synced, if it's still this one."""

        def mark(local: RecordLocalState) -> None:
            # A label stored while the match was being sent stays unsynced
            if local.opinion == opinion.name:
                local.opinion_synced = True

        self._update_record_local(collab_name, key, mark, missing_ok=True)

    def _update_record_local(
        self,
        collab_name: str,
        key: TUpdateRecordKey,
        update: t.Callable[[RecordLocalState], _T],
        *,
        missing_ok: bool,
    ) -> t.Optional[_T]:
        """
        Apply update to a record's local state and save it.

        Returns what update returned. A missing record raises KeyError, or
        with missing_ok returns None.
        """
        record_cls = self._api_cls_for(collab_name).get_record_cls()
        db_key = record_key_to_str(key).encode()
        with self._open_exchange_data(collab_name) as db:
            raw = db.get(db_key)
            if raw is None:
                if missing_ok:
                    return None
                raise KeyError(
                    f"No data for key {key!r} in collaboration {collab_name!r}"
                )
            record = _load_record(raw, record_cls)
            ret = update(record.local)
            db[db_key] = _dump_record(record)
            return ret

    def _open_exchange_uploads(self, name: str) -> t.Any:
        self.exchange_uploads_dir.mkdir(parents=True, exist_ok=True)
        return dbm.open(str(self._exchange_uploads_path(name)), "c")

    def exchange_yield_upload_state(
        self, exchange_name: str, batch_size: int = 100
    ) -> t.Iterator[iface.ExchangeUploads]:
        """
        See ISignalExchangeStore.

        The db is closed between batches, as in iter_dbm_items.
        """
        if not dbm.whichdb(str(self._exchange_uploads_path(exchange_name))):
            return
        for _, raw in iter_dbm_items(
            lambda: self._open_exchange_uploads(exchange_name), batch_size
        ):
            yield _load_uploads(raw)

    def exchange_set_upload_state(
        self, uploads: t.Iterable[iface.ExchangeUploads]
    ) -> None:
        by_exchange: t.Dict[str, t.List[iface.ExchangeUploads]] = {}
        for item in uploads:
            by_exchange.setdefault(item.exchange_name, []).append(item)
        for name in by_exchange:
            if self.exchange_get(name) is None:
                raise KeyError(f"No such collaboration: {name!r}")
        for name, items in by_exchange.items():
            with self._open_exchange_uploads(name) as db, dbm_transaction(db):
                for item in items:
                    key = json.dumps([item.system, item.system_id])
                    db[key] = _dump_uploads(item)

    # IBankStore
    #
    # All banks and their content live in one dbm, keyed by content id,
    # with the next content id and the bank names under reserved keys.
    # Each bank name maps to its _StoredBank: its config, and whether it's
    # being deleted (see _delete_bank).
    #
    # Each exchange has a bank of the same name, whose content is made by
    # fetching: it can be disabled, but not added, removed or deleted
    # directly. Deleting the exchange deletes the bank.

    def _open_bank_db(self) -> t.Any:
        self._dir.mkdir(parents=True, exist_ok=True)
        return dbm.open(str(self.bank_content_db_path), "c")

    @staticmethod
    def _db_banks(db: t.Any) -> t.Dict[str, _StoredBank]:
        ret = {}
        for name, val in json.loads(db.get(_BANKS_KEY, b"{}")).items():
            # Before ratios were stored, each bank stored only an int
            if isinstance(val, int):
                ret[name] = _StoredBank()
            else:
                # Not dacite: this runs for every content lookup
                bank = _StoredBank(**val)
                bank.suppresses = set(bank.suppresses)
                ret[name] = bank
        return ret

    @classmethod
    def _db_live_banks(cls, db: t.Any) -> t.Dict[str, _StoredBank]:
        """The banks that exist: all but those being deleted."""
        return {n: b for n, b in cls._db_banks(db).items() if not b.deleted}

    @staticmethod
    def _db_write_banks(db: t.Any, banks: t.Dict[str, _StoredBank]) -> None:
        db[_BANKS_KEY] = json.dumps(
            {
                n: {**asdict(b), "suppresses": sorted(b.suppresses)}
                for n, b in banks.items()
            }
        )

    @classmethod
    def _db_get_content(
        cls, db: t.Any, content_id: int
    ) -> t.Optional[_StoredBankContent]:
        """Get content by id, or None if missing or left over from a deleted bank."""
        raw = db.get(str(content_id))
        if raw is None:
            return None
        stored = dataclass_json.dataclass_loads(raw.decode(), _StoredBankContent)
        bank = cls._db_banks(db).get(stored.bank)
        if bank is None or bank.deleted:
            return None
        return stored

    @staticmethod
    def _db_reserve_ids(db: t.Any, count: int) -> range:
        """Take the next content ids."""
        first = int(db.get(_NEXT_ID_KEY, b"1"))
        db[_NEXT_ID_KEY] = str(first + count)
        return range(first, first + count)

    @classmethod
    def _db_ensure_bank(cls, db: t.Any, name: str) -> t.Dict[str, _StoredBank]:
        """
        Create a bank if it's missing, and return all banks.

        If an earlier bank with the name is still being deleted, that delete
        is finished first, so none of its content ends up in the new bank.
        """
        banks = cls._db_banks(db)
        existing = banks.get(name)
        if existing is not None and existing.deleted:
            banks = cls._db_finish_delete(db, name)
            existing = None
        if existing is None:
            banks[name] = _StoredBank()
            cls._db_write_banks(db, banks)
        return banks

    @classmethod
    def _db_finish_delete(cls, db: t.Any, name: str) -> t.Dict[str, _StoredBank]:
        """
        Remove all content of a bank marked deleted, then the bank itself.

        Returns the remaining banks.
        """
        # Collect first: deleting keys while iterating is unsafe in some dbms
        to_delete = [
            k
            for k in db.keys()
            if not k.startswith(b"_")
            and dataclass_json.dataclass_loads(db[k].decode(), _StoredBankContent).bank
            == name
        ]
        for k in to_delete:
            del db[k]
        banks = cls._db_banks(db)
        if banks.pop(name, None) is not None:
            cls._db_write_banks(db, banks)
        return banks

    @classmethod
    def _db_remove_content(cls, db: t.Any, bank_name: str, content_id: int) -> int:
        stored = cls._db_get_content(db, content_id)
        if stored is None or stored.bank != bank_name:
            return 0
        del db[str(content_id)]
        return 1

    def _stored_bank_names(self) -> t.List[str]:
        with self._open_bank_db() as db:
            return list(self._db_live_banks(db))

    @staticmethod
    def _check_name_not_reserved(name: str) -> None:
        if name == iface.BankConfig.ALL_BANKS:
            raise ValueError(f"{name!r} is reserved and can't name a bank")

    def _check_not_exchange_bank(self, bank_name: str, action: str) -> None:
        if bank_name in self.exchanges_get():
            raise ValueError(
                f"Can't {action} bank {bank_name!r}: "
                "it holds what was fetched for the collaboration with that name"
            )

    def get_banks(self) -> t.Mapping[str, iface.BankConfig]:
        with self._open_bank_db() as db:
            stored = self._db_live_banks(db)
        # Exchange banks are listed even before their first fetch creates them
        names = dict.fromkeys([*self.exchanges_get(), *stored])
        return {n: stored.get(n, _StoredBank()).as_config(n) for n in names}

    def bank_update(
        self,
        bank: iface.BankConfig,
        *,
        create: bool = False,
        rename_from: t.Optional[str] = None,
    ) -> None:
        """Create a bank, or update its config."""
        if rename_from is not None:
            raise NotImplementedError("CLI banks can't be renamed")
        self._check_name_not_reserved(bank.name)
        ratio = bank.matching_enabled_ratio
        if isinstance(ratio, bool) or not 0.0 <= ratio <= 1.0:
            raise ValueError(
                f"matching_enabled_ratio must be between 0.0 and 1.0, got {ratio!r}"
            )
        collab_names = self.exchanges_get()
        with self._open_bank_db() as db:
            banks = self._db_live_banks(db)
            exists = bank.name in banks or bank.name in collab_names
            if create and exists:
                raise ValueError(f"Bank {bank.name!r} already exists")
            if not create and not exists:
                raise ValueError(f"Bank {bank.name!r} does not exist")
            # An exchange's bank may not be stored yet (see exchange_update)
            banks = self._db_ensure_bank(db, bank.name)
            banks[bank.name].matching_enabled_ratio = float(ratio)
            banks[bank.name].suppresses = set(bank.suppresses)
            self._db_write_banks(db, banks)

    def bank_delete(self, name: str) -> None:
        """
        Delete a bank and its content. An exchange's bank can't be deleted.

        The bank is marked deleted first, so if this is interrupted, its
        remaining content is ignored. Deleting it again, or creating a bank
        with its name, finishes the delete.
        """
        self._check_not_exchange_bank(name, "delete")
        self._delete_bank(name)

    def _delete_bank(self, name: str) -> None:
        """Mark a bank deleted, then remove its content, then the bank."""
        with self._open_bank_db() as db:
            banks = self._db_banks(db)
            # Marked even if it isn't stored, in case its content is
            banks[name] = replace(banks.get(name, _StoredBank()), deleted=True)
            self._db_write_banks(db, banks)
            self._db_finish_delete(db, name)

    def bank_content_get(
        self, id: t.Iterable[int]
    ) -> t.Sequence[iface.BankContentConfig]:
        ret = []
        with self._open_bank_db() as db:
            banks = self._db_banks(db)
            for content_id in id:
                stored = self._db_get_content(db, content_id)
                if stored is None:
                    continue
                ret.append(
                    iface.BankContentConfig(
                        id=content_id,
                        disable_until_ts=stored.disable_until_ts,
                        collab_metadata=stored.collab_metadata,
                        original_media_uri=stored.original_media_uri,
                        bank=banks[stored.bank].as_config(stored.bank),
                    )
                )
        return ret

    def bank_content_get_signals(
        self, id: t.Iterable[int]
    ) -> t.Dict[int, t.Dict[str, str]]:
        ret = {}
        with self._open_bank_db() as db:
            for content_id in id:
                stored = self._db_get_content(db, content_id)
                if stored is not None:
                    ret[content_id] = stored.signals
        return ret

    def bank_content_update(self, val: iface.BankContentConfig) -> None:
        """Update content metadata. Signals and bank membership can't change."""
        with self._open_bank_db() as db:
            stored = self._db_get_content(db, val.id)
            if stored is None:
                raise KeyError(f"No bank content with id {val.id}")
            if stored.bank != val.bank.name:
                raise ValueError(
                    f"Bank content {val.id} is in bank {stored.bank!r}, "
                    f"and can't be moved to {val.bank.name!r}"
                )
            stored.disable_until_ts = val.disable_until_ts
            stored.collab_metadata = {
                k: list(v) for k, v in val.collab_metadata.items()
            }
            stored.original_media_uri = val.original_media_uri
            db[str(val.id)] = dataclass_json.dataclass_dumps(stored)

    def bank_add_content(
        self,
        bank_name: str,
        content_signals: t.Dict[t.Type[SignalType], str],
        config: t.Optional[iface.BankContentConfig] = None,
    ) -> int:
        """Add content to a bank, returning its new sequential id."""
        if bank_name in self.exchanges_get():
            raise KeyError(
                f"Can't add content to bank {bank_name!r}: "
                "it holds what was fetched for the collaboration with that name"
            )
        with self._open_bank_db() as db:
            if bank_name not in self._db_live_banks(db):
                raise KeyError(f"No such bank: {bank_name!r}")
            (content_id,) = self._db_reserve_ids(db, 1)
            stored = _StoredBankContent(
                bank=bank_name,
                signals={st.get_name(): val for st, val in content_signals.items()},
                created_ts=int(time.time()),
            )
            if config is not None:
                stored.disable_until_ts = config.disable_until_ts
                stored.collab_metadata = {
                    k: list(v) for k, v in config.collab_metadata.items()
                }
                stored.original_media_uri = config.original_media_uri
            db[str(content_id)] = dataclass_json.dataclass_dumps(stored)
        return content_id

    def bank_remove_content(self, bank_name: str, content_id: int) -> int:
        """Remove content by id, returning 1 if removed, or 0 if not in the bank."""
        self._check_not_exchange_bank(bank_name, "remove content from")
        with self._open_bank_db() as db:
            return self._db_remove_content(db, bank_name, content_id)

    def get_current_index_build_target(
        self, signal_type: t.Type[SignalType]
    ) -> iface.SignalTypeIndexBuildCheckpoint:
        """
        Only last_item_id is set: the last content id given out, of any type.

        Since ids only increase, it's all bank_yield_content() needs, and
        counting the signals of a type would read every content item.
        """
        with self._open_bank_db() as db:
            last_id = int(db.get(_NEXT_ID_KEY, b"1")) - 1
        return iface.SignalTypeIndexBuildCheckpoint(
            last_item_timestamp=-1, last_item_id=last_id, total_hash_count=-1
        )

    def bank_yield_content(
        self,
        signal_type: t.Optional[t.Type[SignalType]] = None,
        batch_size: int = 100,
        after: t.Optional[iface.SignalTypeIndexBuildCheckpoint] = None,
        until: t.Optional[iface.SignalTypeIndexBuildCheckpoint] = None,
    ) -> t.Iterator[iface.BankContentIterationItem]:
        """
        Yield the signals of all stored bank content, in id order.

        Disabled content is included. The db is closed between batches, so
        it can be used while iterating. Content added meanwhile isn't yielded.
        after and until select ids, (after.last_item_id, until.last_item_id].
        """
        signal_type_name = None if signal_type is None else signal_type.get_name()
        with self._open_bank_db() as db:
            # Only keys are read here, so selecting ids is cheap
            ids = sorted(
                i
                for i in (int(k) for k in db.keys() if not k.startswith(b"_"))
                if (after is None or i > after.last_item_id)
                and (until is None or i <= until.last_item_id)
            )
        for start in range(0, len(ids), batch_size):
            with self._open_bank_db() as db:
                batch = [
                    (i, self._db_get_content(db, i))
                    for i in ids[start : start + batch_size]
                ]
            for content_id, stored in batch:
                if stored is None:
                    continue
                for name, val in stored.signals.items():
                    if signal_type_name in (None, name):
                        yield iface.BankContentIterationItem(
                            signal_type_name=name,
                            signal_val=val,
                            bank_content_id=content_id,
                            bank_content_timestamp=stored.created_ts,
                        )

    def update_collab(self, collab: collab_config.CollaborationConfigBase) -> None:
        """Create or update a collaboration at its configured path."""
        assert collab.api, "didn't set API?"
        path = self.path_for_collab_config(collab)
        dataclass_json.dataclass_dump_file(path, collab)
        self._cache = None

    def delete_collab(self, collab: collab_config.CollaborationConfigBase) -> None:
        """Delete a collaboration at its configured path."""
        self.path_for_collab_config(collab).unlink(missing_ok=True)
        self._cache = None
