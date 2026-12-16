# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import dataclass, field
import dbm
import json
import logging
import pathlib
import time
import typing as t

from dacite import WrongTypeError

from threatexchange.exchanges import collab_config
from threatexchange.exchanges.fetch_state import (
    FetchCheckpointBase,
    FetchedSignalMetadata,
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

# Reserved keys in the bank content db. Content keys are decimal ids,
# so they never start with "_".
_NEXT_ID_KEY = "_next_id"
_BANKS_KEY = "_banks"


@dataclass
class _StoredBankContent:
    """One bank content item, stored under its id in the bank content db."""

    bank: str
    signals: t.Dict[str, str]  # signal type name -> signal value
    created_ts: int  # for index build checkpoints
    disable_until_ts: int = iface.BankContentConfig.ENABLED
    collab_metadata: t.Dict[str, t.List[str]] = field(default_factory=dict)
    original_media_uri: t.Optional[str] = None


class FileCollaborationConfigStore(
    iface.ISignalExchangeStore,
    iface.IBankStore,
):
    """Resolve CLI collaboration configs from JSON files under a CLI state directory."""

    def __init__(
        self,
        fetch_types: t.List[t.Union[SignalExchangeAPI, t.Type[SignalExchangeAPI]]],
        state_dir: pathlib.Path,
    ) -> None:
        self._dir = state_dir.expanduser()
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
        exists = self.exchange_get(cfg.name) is not None
        if create and exists:
            raise ValueError(f"Collaboration {cfg.name!r} already exists")
        if create and cfg.name in self._stored_bank_names():
            raise ValueError(f"A bank named {cfg.name!r} already exists")
        if not create and not exists:
            raise ValueError(f"Collaboration {cfg.name!r} does not exist")
        self.update_collab(cfg)

    def exchange_delete(self, name: str) -> None:
        """Remove the config at its configured path, without touching fetched data."""
        cfg = self.exchange_get(name)
        if cfg is not None:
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

    # These operations are still handled outside the collaboration config store.
    def exchange_api_config_update(self, cfg: iface.SignalExchangeAPIConfig) -> None:
        raise NotImplementedError

    def exchange_get_fetch_status(self, name: str) -> iface.FetchStatus:
        raise NotImplementedError

    def exchange_get_fetch_checkpoint(
        self, name: str
    ) -> t.Optional[FetchCheckpointBase]:
        raise NotImplementedError

    def exchange_start_fetch(self, collab_name: str) -> None:
        raise NotImplementedError

    def exchange_complete_fetch(
        self, collab_name: str, *, is_up_to_date: bool, exception: bool
    ) -> None:
        raise NotImplementedError

    def exchange_commit_fetch(
        self,
        collab: collab_config.CollaborationConfigBase,
        old_checkpoint: t.Optional[FetchCheckpointBase],
        dat: t.Dict[t.Any, t.Any],
        checkpoint: FetchCheckpointBase,
    ) -> None:
        raise NotImplementedError

    def exchange_get_data(
        self, collab_name: str, key: TUpdateRecordKey
    ) -> FetchedSignalMetadata:
        raise NotImplementedError

    # IBankStore
    #
    # Each collaboration is exposed as a bank of its fetched content, which
    # is not stored here and can't be edited through these methods.
    # Other banks and their content live in one dbm, keyed by content id,
    # with the next content id and the bank names under reserved keys.
    # Each bank name maps to the first id it could hold, so content left
    # from an earlier bank with the same name is never mistaken for its own.
    # Bank configs aren't stored: every bank has matching_enabled_ratio=1.0.

    def _open_bank_db(self) -> t.Any:
        self._dir.mkdir(parents=True, exist_ok=True)
        return dbm.open(str(self.bank_content_db_path), "c")

    @staticmethod
    def _db_banks(db: t.Any) -> t.Dict[str, int]:
        return json.loads(db.get(_BANKS_KEY, b"{}"))

    @classmethod
    def _db_get_content(
        cls, db: t.Any, content_id: int
    ) -> t.Optional[_StoredBankContent]:
        """Get content by id, or None if missing or left over from a deleted bank."""
        raw = db.get(str(content_id))
        if raw is None:
            return None
        stored = dataclass_json.dataclass_loads(raw.decode(), _StoredBankContent)
        if content_id < cls._db_banks(db).get(stored.bank, content_id + 1):
            return None
        return stored

    def _stored_bank_names(self) -> t.List[str]:
        with self._open_bank_db() as db:
            return list(self._db_banks(db))

    def get_banks(self) -> t.Mapping[str, iface.BankConfig]:
        names = [*self.exchanges_get(), *self._stored_bank_names()]
        return {n: iface.BankConfig(name=n, matching_enabled_ratio=1.0) for n in names}

    def bank_update(
        self,
        bank: iface.BankConfig,
        *,
        create: bool = False,
        rename_from: t.Optional[str] = None,
    ) -> None:
        """Create a bank. Updates are no-ops, since bank configs aren't stored."""
        if rename_from is not None:
            raise NotImplementedError("CLI banks can't be renamed")
        collab_names = self.exchanges_get()
        with self._open_bank_db() as db:
            banks = self._db_banks(db)
            exists = bank.name in banks or bank.name in collab_names
            if create and exists:
                raise ValueError(f"Bank {bank.name!r} already exists")
            if not create and not exists:
                raise ValueError(f"Bank {bank.name!r} does not exist")
            if create:
                banks[bank.name] = int(db.get(_NEXT_ID_KEY, b"1"))
                db[_BANKS_KEY] = json.dumps(banks)

    def bank_delete(self, name: str) -> None:
        """
        Delete a stored bank and its content.

        The bank is removed first, so if this is interrupted, the leftover
        content is ignored, and deleting a bank with that name removes it.
        Collaboration banks are not affected.
        """
        with self._open_bank_db() as db:
            banks = self._db_banks(db)
            if banks.pop(name, None) is not None:
                db[_BANKS_KEY] = json.dumps(banks)
            # Collect first: deleting keys while iterating is unsafe in some dbms
            to_delete = [
                k
                for k in db.keys()
                if not k.startswith(b"_")
                and dataclass_json.dataclass_loads(
                    db[k].decode(), _StoredBankContent
                ).bank
                == name
            ]
            for k in to_delete:
                del db[k]

    def bank_content_get(
        self, id: t.Iterable[int]
    ) -> t.Sequence[iface.BankContentConfig]:
        ret = []
        with self._open_bank_db() as db:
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
                        bank=iface.BankConfig(stored.bank, matching_enabled_ratio=1.0),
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
        """Add content to a stored bank, returning its new sequential id."""
        with self._open_bank_db() as db:
            if bank_name not in self._db_banks(db):
                raise KeyError(f"No such bank that can take content: {bank_name!r}")
            content_id = int(db.get(_NEXT_ID_KEY, b"1"))
            db[_NEXT_ID_KEY] = str(content_id + 1)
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
        with self._open_bank_db() as db:
            stored = self._db_get_content(db, content_id)
            if stored is None or stored.bank != bank_name:
                return 0
            del db[str(content_id)]
        return 1

    def get_current_index_build_target(
        self, signal_type: t.Type[SignalType]
    ) -> iface.SignalTypeIndexBuildCheckpoint:
        raise NotImplementedError

    def bank_yield_content(
        self,
        signal_type: t.Optional[t.Type[SignalType]] = None,
        batch_size: int = 100,
    ) -> t.Iterator[iface.BankContentIterationItem]:
        """
        Yield the signals of all stored bank content, in id order.

        Disabled content is included. The db is closed between batches, so
        it can be used while iterating. Content added meanwhile isn't yielded.
        """
        signal_type_name = None if signal_type is None else signal_type.get_name()
        with self._open_bank_db() as db:
            ids = sorted(int(k) for k in db.keys() if not k.startswith(b"_"))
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
