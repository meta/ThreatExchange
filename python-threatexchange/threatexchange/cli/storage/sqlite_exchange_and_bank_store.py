# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
The CLI's exchanges (collaborations) and banks, in SQLite.

Foreign keys do the cleanup: deleting an exchange deletes its fetched records,
uploads and banks, deleting a bank deletes its content, and deleting a fetched
record deletes the bank content made from it. So never use INSERT OR REPLACE
on these tables: it deletes the row first, and everything that belongs to it.
"""

from dataclasses import dataclass, field, replace
import json
import logging
import sqlite3
import time
import typing as t

from dacite import DaciteError

from threatexchange.cli import bank_names
from threatexchange.exchanges.collab_config import CollaborationConfigBase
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

# Every column that references another table needs an index (UNIQUE and PRIMARY
# KEY make one), or each deleted row scans the whole referencing table.
_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS exchange (
        name TEXT PRIMARY KEY,
        api TEXT NOT NULL,
        config TEXT NOT NULL,
        checkpoint TEXT,
        checkpoint_ts INTEGER,
        running_fetch_start_ts INTEGER,
        last_fetch_complete_ts INTEGER,
        last_fetch_succeeded INTEGER,
        up_to_date INTEGER NOT NULL DEFAULT 0,
        -- Records are stamped with this. A full refetch increments it, and once
        -- up to date deletes the records with an older one, which it didn't see.
        fetch_generation INTEGER NOT NULL DEFAULT 0,
        full_refetch_in_progress INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS exchange_record (
        id INTEGER PRIMARY KEY,
        exchange TEXT NOT NULL REFERENCES exchange ON DELETE CASCADE,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        fetch_generation INTEGER NOT NULL,
        opinion TEXT,
        opinion_ts INTEGER,
        opinion_signal_types TEXT NOT NULL DEFAULT '[]',
        opinion_synced INTEGER NOT NULL DEFAULT 1,
        UNIQUE (exchange, key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS exchange_upload (
        exchange TEXT NOT NULL REFERENCES exchange ON DELETE CASCADE,
        system TEXT NOT NULL,
        system_id TEXT NOT NULL,
        signals TEXT NOT NULL,
        PRIMARY KEY (exchange, system, system_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS bank (
        name TEXT PRIMARY KEY,
        -- Set for an exchange's own bank and its label banks
        exchange TEXT REFERENCES exchange ON DELETE CASCADE,
        matching_enabled_ratio REAL NOT NULL DEFAULT 1.0,
        suppresses TEXT NOT NULL DEFAULT '[]'
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS bank_exchange ON bank (exchange)
    """,
    """
    CREATE TABLE IF NOT EXISTS bank_content (
        -- AUTOINCREMENT, as indices hold ids, so they must never be reused
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        bank TEXT NOT NULL REFERENCES bank ON DELETE CASCADE,
        -- The fetched record it was made from, if any
        record_id INTEGER UNIQUE REFERENCES exchange_record ON DELETE CASCADE,
        signals TEXT NOT NULL,
        created_ts INTEGER NOT NULL,
        disable_until_ts INTEGER NOT NULL DEFAULT 1,
        collab_metadata TEXT NOT NULL DEFAULT '{}',
        original_media_uri TEXT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS bank_content_bank ON bank_content (bank)
    """,
)


@dataclass
class RecordOpinion:
    """
    Our opinion of a fetched record, to share with its exchange.

    ON_PLATFORM for a match, or a label from `tx label`. Matches are shared,
    feedback isn't sent yet. Fetching updates to the record doesn't change it.
    """

    opinion: t.Optional[str] = None  # a SignalOpinionCategory name
    opinion_ts: t.Optional[int] = None
    # Names of the signal types that content matched the record on
    opinion_signal_types: t.List[str] = field(default_factory=list)
    opinion_synced: bool = True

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


class SqliteExchangeAndBankStore(iface.ISignalExchangeStore, iface.IBankStore):
    """
    The CLI's exchanges and banks, in the db it's given (see sqlite_db.py).

    Each exchange owns a bank with its name, holding one bank content item
    per fetched record with signals. Only fetching changes that content
    (though it can be disabled), and deleting the exchange deletes it.

    This never commits: the caller does.
    """

    def __init__(
        self,
        db: sqlite3.Connection,
        fetch_types: t.Iterable[t.Union[SignalExchangeAPI, TSignalExchangeAPICls]],
        *,
        signal_types: t.Iterable[t.Type[SignalType]] = (),
    ) -> None:
        self._db = db
        self._signal_types = list(signal_types)
        self._api_by_name: t.Dict[str, TSignalExchangeAPICls] = {
            ft.get_name(): ft if isinstance(ft, type) else type(ft)
            for ft in fetch_types
        }
        for statement in _SCHEMA:
            db.execute(statement)

    def _one(self, sql: str, *args: t.Any) -> t.Optional[sqlite3.Row]:
        return t.cast(t.Optional[sqlite3.Row], self._db.execute(sql, args).fetchone())

    def _iter_rows(
        self, select: str, *args: t.Any, batch_size: int = 1000
    ) -> t.Iterator[sqlite3.Row]:
        """
        Yield the rows of a select in rowid order, reading them in batches.

        The select needs a rowid column, and to end in a WHERE. No statement
        is open between batches, so the caller can write and commit while
        iterating, and stopping early doesn't keep the db locked.
        """
        last = 0
        while rows := self._db.execute(
            f"{select} AND rowid > ? ORDER BY rowid LIMIT ?",
            (*args, last, max(batch_size, 1)),
        ).fetchall():
            yield from rows
            last = rows[-1]["rowid"]

    # Exchange configs

    def exchanges_get(self) -> t.Mapping[str, CollaborationConfigBase]:
        ret = {}
        for name, api, config in self._db.execute(
            "SELECT name, api, config FROM exchange ORDER BY rowid"
        ).fetchall():
            api_cls = self._api_by_name.get(api)
            if api_cls is None:
                logging.warning("Ignoring collab %s of unknown type: %s", name, api)
                continue
            try:
                ret[name] = dataclass_json.dataclass_loads(
                    config, api_cls.get_config_cls()
                )
            except DaciteError:
                logging.exception("Failed to parse collab config: %s", name)
        return ret

    def _has_exchange(self, name: str) -> bool:
        return self._one("SELECT 1 FROM exchange WHERE name = ?", name) is not None

    def exchange_update(
        self, cfg: CollaborationConfigBase, *, create: bool = False
    ) -> None:
        """Create or update an exchange. Creating it also creates its bank."""
        exists = self._has_exchange(cfg.name)
        if create and exists:
            raise ValueError(f"Collaboration {cfg.name!r} already exists")
        if not create and not exists:
            raise ValueError(f"Collaboration {cfg.name!r} does not exist")
        config = dataclass_json.dataclass_dumps(cfg)
        if not create:
            self._db.execute(
                "UPDATE exchange SET api = ?, config = ? WHERE name = ?",
                (cfg.api, config, cfg.name),
            )
            return
        if self.get_bank(cfg.name) is not None:
            raise ValueError(f"A bank named {cfg.name!r} already exists")
        self._check_name_not_reserved(cfg.name)
        self.exchange_import(cfg.name, cfg.api, config)

    def exchange_import(self, name: str, api: str, config: str) -> None:
        """Add an exchange from its JSON config, even if its API isn't installed"""
        self._db.execute(
            "INSERT INTO exchange (name, api, config) VALUES (?, ?, ?)",
            (name, api, config),
        )
        self._db.execute(
            "INSERT INTO bank (name, exchange) VALUES (?, ?)", (name, name)
        )

    def exchange_delete(self, name: str) -> None:
        """
        Delete an exchange, with everything fetched for it, and its banks.

        The banks are its own and its label banks (see bank_update). Nothing
        is taken back from the exchange: signals uploaded to it stay there,
        but what we know about them is deleted.
        """
        self._db.execute("DELETE FROM exchange WHERE name = ?", (name,))

    def exchange_apis_get_configs(
        self,
    ) -> t.Mapping[str, iface.SignalExchangeAPIConfig]:
        # The CLI loads credentials separately in its command context.
        return {
            name: iface.SignalExchangeAPIConfig(api_cls=api)
            for name, api in self._api_by_name.items()
        }

    def exchange_get_client(
        self, collab_config: CollaborationConfigBase
    ) -> TSignalExchangeAPI:
        return self._api_by_name[collab_config.api].for_collab(collab_config)

    def exchange_api_config_update(self, cfg: iface.SignalExchangeAPIConfig) -> None:
        raise NotImplementedError

    # Fetching

    def _api_cls_for(self, name: str) -> TSignalExchangeAPICls:
        """The API class of a stored exchange, or raise KeyError."""
        row = self._one("SELECT api FROM exchange WHERE name = ?", name)
        if row is None:
            raise KeyError(f"No such collaboration: {name!r}")
        api_cls = self._api_by_name.get(row["api"])
        if api_cls is None:
            raise KeyError(f"Unknown exchange API: {row['api']!r}")
        return api_cls

    def exchange_get_fetch_status(self, name: str) -> iface.FetchStatus:
        row = self._one(
            "SELECT *, (SELECT count(*) FROM exchange_record WHERE exchange = name)"
            " AS fetched_items FROM exchange WHERE name = ?",
            name,
        )
        if row is None:
            return iface.FetchStatus.get_default()
        ok = row["last_fetch_succeeded"]
        return iface.FetchStatus(
            checkpoint_ts=row["checkpoint_ts"],
            running_fetch_start_ts=row["running_fetch_start_ts"],
            last_fetch_complete_ts=row["last_fetch_complete_ts"],
            last_fetch_succeeded=None if ok is None else bool(ok),
            up_to_date=bool(row["up_to_date"]),
            fetched_items=row["fetched_items"],
        )

    def exchange_get_fetch_checkpoint(
        self, name: str
    ) -> t.Optional[FetchCheckpointBase]:
        row = self._one("SELECT api, checkpoint FROM exchange WHERE name = ?", name)
        if row is None or row["checkpoint"] is None:
            return None
        api_cls = self._api_by_name.get(row["api"])
        if api_cls is None:
            return None
        return dataclass_json.dataclass_loads(
            row["checkpoint"], api_cls.get_checkpoint_cls()
        )

    def exchange_request_full_refetch(self, collab_name: str) -> None:
        """
        Make the next fetch start over, without a checkpoint.

        Unlike deleting the exchange, the stored records are kept until that
        fetch is up to date: then any it didn't see are deleted, as if the
        API deleted them. Records it sees keep their opinions.
        """
        self._db.execute(
            "UPDATE exchange SET checkpoint = NULL, checkpoint_ts = NULL,"
            " up_to_date = 0 WHERE name = ?",
            (collab_name,),
        )

    def exchange_start_fetch(self, collab_name: str) -> None:
        """
        Record the start of a fetch.

        A fetch without a checkpoint is a full refetch: see
        exchange_request_full_refetch.
        """
        self._db.execute(
            "UPDATE exchange SET running_fetch_start_ts = ? WHERE name = ?",
            (int(time.time()), collab_name),
        )
        self._db.execute(
            "UPDATE exchange SET fetch_generation = fetch_generation + 1,"
            " full_refetch_in_progress = 1"
            " WHERE name = ? AND checkpoint IS NULL AND NOT full_refetch_in_progress",
            (collab_name,),
        )

    def exchange_complete_fetch(
        self, collab_name: str, *, is_up_to_date: bool, exception: bool
    ) -> None:
        """
        Record the end of a fetch.

        If it ends a full refetch that is now up to date, records it didn't
        see are deleted, with their bank content.
        """
        self._db.execute(
            "UPDATE exchange SET running_fetch_start_ts = NULL,"
            " last_fetch_complete_ts = ?, last_fetch_succeeded = ?, up_to_date = ?"
            " WHERE name = ?",
            (int(time.time()), not exception, is_up_to_date, collab_name),
        )
        if is_up_to_date and not exception:
            self._db.execute(
                "DELETE FROM exchange_record WHERE exchange = ? AND fetch_generation"
                " < (SELECT fetch_generation FROM exchange WHERE name = ?"
                " AND full_refetch_in_progress)",
                (collab_name, collab_name),
            )
            self._db.execute(
                "UPDATE exchange SET full_refetch_in_progress = 0 WHERE name = ?",
                (collab_name,),
            )

    def _record_to_signals(
        self,
        api_cls: TSignalExchangeAPICls,
        collab: CollaborationConfigBase,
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

    def exchange_commit_fetch(
        self,
        collab: CollaborationConfigBase,
        old_checkpoint: t.Optional[FetchCheckpointBase],
        dat: t.Dict[t.Any, t.Any],
        checkpoint: FetchCheckpointBase,
    ) -> None:
        """
        Store fetched records and the checkpoint after them.

        Each update is merged into the stored record with the API's
        fetch_value_merge, and the exchange's bank is kept in sync: one bank
        content item per record with signals, whose collab_metadata points
        back at the record. A merge result of None deletes the record.
        """
        api_cls = self._api_cls_for(collab.name)
        row = self._one(
            "SELECT fetch_generation FROM exchange WHERE name = ?", collab.name
        )
        assert row is not None
        now = int(time.time())
        for key, val in dat.items():
            self._merge_record(api_cls, collab, key, val, row[0], now)
        ts = checkpoint.get_progress_timestamp()
        self._db.execute(
            "UPDATE exchange SET checkpoint = ?, checkpoint_ts = ? WHERE name = ?",
            (
                dataclass_json.dataclass_dumps(checkpoint),
                now if ts is None else ts,
                collab.name,
            ),
        )

    def _merge_record(
        self,
        api_cls: TSignalExchangeAPICls,
        collab: CollaborationConfigBase,
        key: TUpdateRecordKey,
        val: t.Any,
        generation: int,
        now: int,
    ) -> None:
        """Merge one fetched update into its record, and sync its bank content."""
        key_str = record_key_to_str(key)
        row = self._one(
            "SELECT id, value FROM exchange_record WHERE exchange = ? AND key = ?",
            collab.name,
            key_str,
        )
        old = None
        if row is not None:
            old = dataclass_json.dataclass_loads(row["value"], api_cls.get_record_cls())
        merged = api_cls.fetch_value_merge(old, val)
        if merged is None:
            if row is not None:
                self._db.execute(
                    "DELETE FROM exchange_record WHERE id = ?", (row["id"],)
                )
            return
        # Convert first, so a bad record fails before anything is written
        signals = self._record_to_signals(api_cls, collab, key, merged)
        value = dataclass_json.dataclass_dumps(merged)
        if row is None:
            record_id = self._db.execute(
                "INSERT INTO exchange_record (exchange, key, value, fetch_generation)"
                " VALUES (?, ?, ?, ?)",
                (collab.name, key_str, value, generation),
            ).lastrowid
        else:
            record_id = row["id"]
            self._db.execute(
                "UPDATE exchange_record SET value = ?, fetch_generation = ?"
                " WHERE id = ?",
                (value, generation, record_id),
            )
        if not signals:
            self._db.execute(
                "DELETE FROM bank_content WHERE record_id = ?", (record_id,)
            )
            return
        signals_str = json.dumps(signals)
        content = self._one(
            "SELECT id, signals FROM bank_content WHERE record_id = ?", record_id
        )
        if content is None:
            self._db.execute(
                "INSERT INTO bank_content"
                " (bank, record_id, signals, created_ts, collab_metadata)"
                " VALUES (?, ?, ?, ?, ?)",
                (
                    collab.name,
                    record_id,
                    signals_str,
                    now,
                    json.dumps({collab.name: [key_str]}),
                ),
            )
        elif json.loads(content["signals"]) != signals:
            # The id stays the same. The new created_ts shows it changed.
            self._db.execute(
                "UPDATE bank_content SET signals = ?, created_ts = ? WHERE id = ?",
                (signals_str, now, content["id"]),
            )

    def exchange_get_data(
        self, collab_name: str, key: TUpdateRecordKey
    ) -> FetchedSignalMetadata:
        """The stored record for a key, or raise KeyError."""
        record_cls = self._api_cls_for(collab_name).get_record_cls()
        row = self._one(
            "SELECT value FROM exchange_record WHERE exchange = ? AND key = ?",
            collab_name,
            record_key_to_str(key),
        )
        if row is None:
            raise KeyError(f"No data for key {key!r} in collaboration {collab_name!r}")
        return t.cast(
            FetchedSignalMetadata,
            dataclass_json.dataclass_loads(row["value"], record_cls),
        )

    def exchange_yield_data(
        self, collab_name: str
    ) -> t.Iterator[t.Tuple[TUpdateRecordKey, FetchedSignalMetadata]]:
        """
        Yield every stored record of an exchange, with its fetch_iter key.

        Not part of ISignalExchangeStore, which HMA implements too: only the
        CLI needs it, for `tx dataset`.
        """
        record_cls = self._api_cls_for(collab_name).get_record_cls()
        # The + stops SQLite from using the index on exchange, which would
        # read and sort all of the exchange's records again for every batch
        for row in self._iter_rows(
            "SELECT rowid AS rowid, key, value FROM exchange_record"
            " WHERE +exchange = ?",
            collab_name,
        ):
            yield record_key_from_str(row["key"]), dataclass_json.dataclass_loads(
                row["value"], record_cls
            )

    # Opinions

    def record_opinion_get(
        self, collab_name: str, key: TUpdateRecordKey
    ) -> t.Optional[RecordOpinion]:
        """Our opinion of a record, or None if there is no such record."""
        row = self._one(
            "SELECT opinion, opinion_ts, opinion_signal_types, opinion_synced"
            " FROM exchange_record WHERE exchange = ? AND key = ?",
            collab_name,
            record_key_to_str(key),
        )
        if row is None:
            return None
        return RecordOpinion(row[0], row[1], json.loads(row[2]), bool(row[3]))

    def exchange_set_opinion(
        self,
        collab_name: str,
        key: TUpdateRecordKey,
        opinion: SignalOpinionCategory,
        signal_types: t.Iterable[t.Type[SignalType]],
    ) -> bool:
        """See ISignalExchangeStore and RecordOpinion.set_opinion."""
        self._api_cls_for(collab_name)  # Raises if there is no such exchange
        stored = self.record_opinion_get(collab_name, key)
        if stored is None:
            raise KeyError(f"No data for key {key!r} in collaboration {collab_name!r}")
        ret = stored.set_opinion(opinion, signal_types, int(time.time()))
        self._db.execute(
            "UPDATE exchange_record SET opinion = ?, opinion_ts = ?,"
            " opinion_signal_types = ?, opinion_synced = ?"
            " WHERE exchange = ? AND key = ?",
            (
                stored.opinion,
                stored.opinion_ts,
                json.dumps(stored.opinion_signal_types),
                stored.opinion_synced,
                collab_name,
                record_key_to_str(key),
            ),
        )
        return ret

    def exchange_mark_opinion_synced(
        self, collab_name: str, key: TUpdateRecordKey, opinion: SignalOpinionCategory
    ) -> None:
        """Mark the stored opinion synced, if it's still this one."""
        self._db.execute(
            "UPDATE exchange_record SET opinion_synced = 1"
            " WHERE exchange = ? AND key = ? AND opinion = ?",
            (collab_name, record_key_to_str(key), opinion.name),
        )

    def exchange_yield_unsynced_opinions(
        self, exchange_name: str, batch_size: int = 100
    ) -> t.Iterator[iface.UnsyncedOpinion]:
        """See ISignalExchangeStore."""
        record_cls = self._api_cls_for(exchange_name).get_record_cls()
        types = {s.get_name(): s for s in self._signal_types}
        for row in self._iter_rows(
            "SELECT rowid AS rowid, key, value, opinion, opinion_signal_types"
            " FROM exchange_record"
            " WHERE +exchange = ? AND opinion IS NOT NULL AND NOT opinion_synced",
            exchange_name,
            batch_size=batch_size,
        ):
            yield iface.UnsyncedOpinion(
                record_key_from_str(row["key"]),
                dataclass_json.dataclass_loads(row["value"], record_cls),
                SignalOpinionCategory[row["opinion"]],
                [
                    types[n]
                    for n in json.loads(row["opinion_signal_types"])
                    if n in types
                ],
            )

    # Uploads

    def exchange_yield_upload_state(
        self, exchange_name: str, batch_size: int = 100
    ) -> t.Iterator[iface.ExchangeUploads]:
        for row in self._iter_rows(
            "SELECT rowid AS rowid, * FROM exchange_upload WHERE +exchange = ?",
            exchange_name,
            batch_size=batch_size,
        ):
            yield iface.ExchangeUploads(
                exchange_name,
                row["system"],
                row["system_id"],
                [_load_upload(s) for s in json.loads(row["signals"])],
            )

    def exchange_set_upload_state(
        self, uploads: t.Iterable[iface.ExchangeUploads]
    ) -> None:
        for u in uploads:
            if not self._has_exchange(u.exchange_name):
                raise KeyError(f"No such collaboration: {u.exchange_name!r}")
            self._db.execute(
                "INSERT INTO exchange_upload VALUES (?, ?, ?, ?)"
                " ON CONFLICT DO UPDATE SET signals = excluded.signals",
                (
                    u.exchange_name,
                    u.system,
                    u.system_id,
                    json.dumps([_dump_upload(s) for s in u.signals]),
                ),
            )

    # IBankStore

    @staticmethod
    def _check_name_not_reserved(name: str) -> None:
        if name == iface.BankConfig.ALL_BANKS:
            raise ValueError(f"{name!r} is reserved and can't name a bank")

    def _check_not_exchange_bank(self, bank_name: str, action: str) -> None:
        if self._has_exchange(bank_name):
            raise ValueError(
                f"Can't {action} bank {bank_name!r}: "
                "it holds what was fetched for the collaboration with that name"
            )

    @staticmethod
    def _bank_config(row: sqlite3.Row) -> iface.BankConfig:
        return iface.BankConfig(
            row["name"],
            row["matching_enabled_ratio"],
            suppresses=set(json.loads(row["suppresses"])),
        )

    def get_banks(self) -> t.Mapping[str, iface.BankConfig]:
        rows = self._db.execute("SELECT * FROM bank ORDER BY rowid").fetchall()
        return {r["name"]: self._bank_config(r) for r in rows}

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
        exists = self.get_bank(bank.name) is not None
        if create and exists:
            raise ValueError(f"Bank {bank.name!r} already exists")
        if not create and not exists:
            raise ValueError(f"Bank {bank.name!r} does not exist")
        if create:
            # An exchange's label banks (see bank_names.py) belong to it, so
            # they're deleted with it
            self._db.execute(
                "INSERT INTO bank (name, exchange) VALUES"
                " (?1, (SELECT name FROM exchange WHERE ?1 IN (name || ?2, name || ?3)))",
                (bank.name, bank_names.CONFIRMED_SUFFIX, bank_names.IGNORE_SUFFIX),
            )
        self._db.execute(
            "UPDATE bank SET matching_enabled_ratio = ?, suppresses = ?"
            " WHERE name = ?",
            (float(ratio), json.dumps(sorted(bank.suppresses)), bank.name),
        )

    def bank_delete(self, name: str) -> None:
        """Delete a bank and its content. An exchange's bank can't be deleted."""
        self._check_not_exchange_bank(name, "delete")
        self._db.execute("DELETE FROM bank WHERE name = ?", (name,))

    def bank_content_get(
        self, id: t.Iterable[int]
    ) -> t.Sequence[iface.BankContentConfig]:
        ret = []
        for content_id in id:
            row = self._one(
                "SELECT * FROM bank_content JOIN bank ON bank = bank.name"
                " WHERE id = ?",
                content_id,
            )
            if row is not None:
                ret.append(
                    iface.BankContentConfig(
                        id=content_id,
                        disable_until_ts=row["disable_until_ts"],
                        collab_metadata=json.loads(row["collab_metadata"]),
                        original_media_uri=row["original_media_uri"],
                        bank=self._bank_config(row),
                    )
                )
        return ret

    def bank_content_get_signals(
        self, id: t.Iterable[int]
    ) -> t.Dict[int, t.Dict[str, str]]:
        ret = {}
        for content_id in id:
            row = self._one("SELECT signals FROM bank_content WHERE id = ?", content_id)
            if row is not None:
                ret[content_id] = json.loads(row["signals"])
        return ret

    def bank_content_update(self, val: iface.BankContentConfig) -> None:
        """Update content metadata. Signals and bank membership can't change."""
        row = self._one("SELECT bank FROM bank_content WHERE id = ?", val.id)
        if row is None:
            raise KeyError(f"No bank content with id {val.id}")
        if row["bank"] != val.bank.name:
            raise ValueError(
                f"Bank content {val.id} is in bank {row['bank']!r}, "
                f"and can't be moved to {val.bank.name!r}"
            )
        self._db.execute(
            "UPDATE bank_content SET disable_until_ts = ?, collab_metadata = ?,"
            " original_media_uri = ? WHERE id = ?",
            (
                val.disable_until_ts,
                _dump_metadata(val.collab_metadata),
                val.original_media_uri,
                val.id,
            ),
        )

    def bank_add_content(
        self,
        bank_name: str,
        content_signals: t.Dict[t.Type[SignalType], str],
        config: t.Optional[iface.BankContentConfig] = None,
    ) -> int:
        """Add content to a bank, returning its new sequential id."""
        if self._has_exchange(bank_name):
            raise KeyError(
                f"Can't add content to bank {bank_name!r}: "
                "it holds what was fetched for the collaboration with that name"
            )
        if self.get_bank(bank_name) is None:
            raise KeyError(f"No such bank: {bank_name!r}")
        content_id = self._db.execute(
            "INSERT INTO bank_content (bank, signals, created_ts) VALUES (?, ?, ?)",
            (
                bank_name,
                json.dumps({s.get_name(): v for s, v in content_signals.items()}),
                int(time.time()),
            ),
        ).lastrowid
        assert content_id is not None
        if config is not None:
            bank = replace(config.bank, name=bank_name)
            self.bank_content_update(replace(config, id=content_id, bank=bank))
        return content_id

    def bank_remove_content(self, bank_name: str, content_id: int) -> int:
        """Remove content by id, returning 1 if removed, or 0 if not in the bank."""
        self._check_not_exchange_bank(bank_name, "remove content from")
        return self._db.execute(
            "DELETE FROM bank_content WHERE id = ? AND bank = ?",
            (content_id, bank_name),
        ).rowcount

    def get_current_index_build_target(
        self, signal_type: t.Type[SignalType]
    ) -> iface.SignalTypeIndexBuildCheckpoint:
        """
        Only last_item_id is set: the last content id given out, of any type.

        Since ids only increase, it's all bank_yield_content() needs.
        """
        return iface.SignalTypeIndexBuildCheckpoint(
            last_item_timestamp=-1,
            last_item_id=self._last_content_id(),
            total_hash_count=-1,
        )

    def _last_content_id(self) -> int:
        # Where AUTOINCREMENT keeps the last id given out
        row = self._one("SELECT seq FROM sqlite_sequence WHERE name = 'bank_content'")
        return 0 if row is None else row["seq"]

    def bank_yield_content(
        self,
        signal_type: t.Optional[t.Type[SignalType]] = None,
        batch_size: int = 100,
        after: t.Optional[iface.SignalTypeIndexBuildCheckpoint] = None,
        until: t.Optional[iface.SignalTypeIndexBuildCheckpoint] = None,
    ) -> t.Iterator[iface.BankContentIterationItem]:
        """
        Yield the signals of all stored bank content, in id order.

        Disabled content is included. Content added while iterating isn't
        yielded. after and until select ids, (after.last_item_id,
        until.last_item_id].
        """
        only = None if signal_type is None else signal_type.get_name()
        for row in self._iter_rows(
            "SELECT id AS rowid, signals, created_ts FROM bank_content"
            " WHERE id > ? AND id <= ?",
            0 if after is None else after.last_item_id,
            self._last_content_id() if until is None else until.last_item_id,
            batch_size=batch_size,
        ):
            for name, val in json.loads(row["signals"]).items():
                if only in (None, name):
                    yield iface.BankContentIterationItem(
                        signal_type_name=name,
                        signal_val=val,
                        bank_content_id=row["rowid"],
                        bank_content_timestamp=row["created_ts"],
                    )


def _dump_metadata(val: t.Mapping[str, t.Sequence[str]]) -> str:
    return json.dumps({k: list(v) for k, v in val.items()})


def _dump_upload(s: iface.SignalUpload) -> t.List[t.Any]:
    key = None if s.exchange_id is None else record_key_to_str(s.exchange_id)
    return [s.signal_type, s.signal_str, s.state.value, key]


def _load_upload(raw: t.List[t.Any]) -> iface.SignalUpload:
    signal_type, signal_str, state, key = raw
    return iface.SignalUpload(
        signal_type,
        signal_str,
        iface.UploadState(state),
        None if key is None else record_key_from_str(key),
    )
