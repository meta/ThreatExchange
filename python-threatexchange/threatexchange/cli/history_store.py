# Copyright (c) Meta Platforms, Inc. and affiliates.

import os
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
import typing as t
from types import TracebackType

from dacite import DaciteError

from threatexchange.storage.interfaces import SignalQueryHistoryRecord, ISignalQueryHistoryStore
from threatexchange.utils import dataclass_json


@dataclass
class _History:
    records: list[SignalQueryHistoryRecord]


class FileHistoryStore(ISignalQueryHistoryStore):
    """
    Keep a JSON snapshot under the user's CLI state directory.

    Concurrent appends can lose updates.
    """

    def __init__(self, filepath: Path, limit: int | None) -> None:
        if limit is not None and limit < 1:
            raise ValueError("History limit must be positive")
        self._filepath = filepath
        self._limit = limit
        self._records: t.Optional[list[SignalQueryHistoryRecord]] = None
        self._pending: list[SignalQueryHistoryRecord] = []
        self._open_level = 0

    @classmethod
    def init(cls, limit: int | None = 1000) -> t.Self:
        state_dir = Path(os.getenv("TX_STATEDIR", "~/.threatexchange"))
        return cls(
            state_dir.expanduser().absolute() / "history.json", limit
        )

    def _read(self) -> list[SignalQueryHistoryRecord]:
        if self._records is None:
            try:
                with self._filepath.open() as file:
                    self._records = dataclass_json.dataclass_load(
                        file, _History).records
            except FileNotFoundError:
                return []
            except (ValueError, TypeError, DaciteError):
                raise ValueError("Invalid CLI history file") from None
        return self._records

    def list(self, last_n: int | None = None) -> list[SignalQueryHistoryRecord]:
        ret = self._read()
        if last_n is None:
            return ret
        return ret[::-1][:last_n]

    def append(self, record: SignalQueryHistoryRecord) -> str:
        self._pending.append(record)
        if self._open_level <= 0:
            self._write()
        return record.id

    def _write(self) -> None:
        if not self._pending:
            return
        pending_ids = {p.id for p in self._pending}
        # If we somehow duplicated a UUID, the new one will replace the old one.
        records = [r for r in self._read() if r.id not in pending_ids]
        records.extend(self._pending)

        if self._limit is not None:
            records = records[-self._limit:]
        self._filepath.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Close the temporary file before replacement so this also works on Windows.
        file = NamedTemporaryFile(
            mode="w", dir=self._filepath.parent, delete=False
        )
        tmp = Path(file.name)
        try:
            with file:
                dataclass_json.dataclass_dump(file, _History(records))
            tmp.replace(self._filepath)
        finally:
            self._pending.clear()
            self._records = None
            tmp.unlink(missing_ok=True)

    def get(self, id: str) -> SignalQueryHistoryRecord | None:
        return next((record for record in self._read() if record.id == id), None)

    def __enter__(self) -> t.Self:
        self._open_level += 1
        return self

    def __exit__(self,
                 exc_type: type[BaseException] | None,
                 exc_val: BaseException | None,
                 exc_tb: TracebackType | None,
                 ):
        self._open_level -= 1
        if self._open_level == 0:
            self._write()
