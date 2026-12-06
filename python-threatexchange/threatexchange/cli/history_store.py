# Copyright (c) Meta Platforms, Inc. and affiliates.

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal, Self
from uuid import uuid4

from dacite import DaciteError

from threatexchange.utils import dataclass_json


@dataclass(frozen=True)
class TypedHash:
    signal_type: str
    value: str


@dataclass(frozen=True)
class SourceHashes:
    kind: Literal["file", "url", "stdin"]
    reference: str  # The literal file or URL argument, or "stdin".
    hashes: tuple[TypedHash, ...]


@dataclass(frozen=True)
class HistoryRecord:
    sources: tuple[SourceHashes, ...]
    id: str = ""  # Assigned on append.


class HistoryStore(ABC):
    """Storage for typed hashes grouped by input within each CLI invocation."""

    @classmethod
    @abstractmethod
    def init(cls, limit: int, *, state_dir: Path | None = None) -> Self:
        """Use the CLI state directory by default. Retain the newest limit on append."""

    @abstractmethod
    def list(self, last_n: int) -> list[HistoryRecord]:
        """Return up to last_n records, newest first. Zero returns none."""

    @abstractmethod
    def append(self, record: HistoryRecord) -> str:
        """Save the invocation with a fresh opaque ID and return that ID."""

    @abstractmethod
    def get(self, id: str) -> HistoryRecord | None:
        """Return the record with this ID, or None if it isn't retained."""


@dataclass
class _History:
    records: list[HistoryRecord]


class FileHistoryStore(HistoryStore):
    """
    Keep a JSON snapshot under the user's CLI state directory.

    Each append rewrites the retained records. Concurrent appends can lose updates.
    """

    def __init__(self, path: Path, limit: int) -> None:
        if limit < 1:
            raise ValueError("History limit must be positive")
        self._path = path
        self._limit = limit

    @classmethod
    def init(cls, limit: int, *, state_dir: Path | None = None) -> Self:
        if state_dir is None:
            state_dir = Path(os.getenv("TX_STATEDIR", "~/.threatexchange"))
        return cls(
            state_dir.expanduser().absolute() / "history" / "records.json", limit
        )

    def _read(self) -> list[HistoryRecord]:
        try:
            with self._path.open(encoding="utf-8") as file:
                records = dataclass_json.dataclass_load(file, _History).records
        except FileNotFoundError:
            return []
        except (ValueError, TypeError, DaciteError):
            raise ValueError("Invalid CLI history file") from None
        if any(not record.id for record in records):
            raise ValueError("Invalid CLI history file: record is missing an ID")
        return records

    def list(self, last_n: int) -> list[HistoryRecord]:
        if last_n < 0:
            raise ValueError("History listing size must not be negative")
        return self._read()[::-1][:last_n] if last_n else []

    def append(self, record: HistoryRecord) -> str:
        records = self._read()
        record = replace(
            record,
            id=str(uuid4()),
            sources=tuple(
                replace(source, reference="stdin") if source.kind == "stdin" else source
                for source in record.sources
            ),
        )
        records.append(record)
        self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Close the temporary file before replacement so this also works on Windows.
        file = NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self._path.parent, delete=False
        )
        tmp = Path(file.name)
        try:
            with file:
                dataclass_json.dataclass_dump(file, _History(records[-self._limit :]))
            tmp.replace(self._path)
        finally:
            tmp.unlink(missing_ok=True)
        return record.id

    def get(self, id: str) -> HistoryRecord | None:
        return next((record for record in self._read() if record.id == id), None)
