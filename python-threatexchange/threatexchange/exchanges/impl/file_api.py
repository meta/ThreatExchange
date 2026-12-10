# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
A solution that allows loading signals directly from a file.

This is useful if you don't have access to an API, but still have a list of
hashes from somewhere.
"""

import locale
import os
import typing as t
from dataclasses import dataclass, field
from pathlib import Path

from threatexchange.exchanges import fetch_state as state
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPIWithSimpleUpdates,
)
from threatexchange.exchanges.collab_config import CollaborationConfigWithDefaults
from threatexchange.exchanges.write_api_mixins import ExchangeWithUpload
from threatexchange.signal_type.signal_base import SignalType

_TypedDelta = state.FetchDelta[
    t.Tuple[str, str],
    state.FetchedSignalMetadata,
    state.FetchCheckpointBase,
]


@dataclass
class _FileCollaborationConfigRequiredFields:
    filename: str = field(
        metadata={"help": "the absolute file path to the signal file"}
    )


@dataclass
class FileCollaborationConfig(
    CollaborationConfigWithDefaults, _FileCollaborationConfigRequiredFields
):
    signal_type: t.Optional[str] = field(
        default=None,
        metadata={
            "help": "if the file row doesn't list the signal type, interpret as this type (SignalType.get_name())",
            "metavar": "SIGNAL_TYPE",
        },
    )


@dataclass
class LocalFileSignalExchangeAPI(
    SignalExchangeAPIWithSimpleUpdates[
        FileCollaborationConfig,
        state.FetchCheckpointBase,
        state.FetchedSignalMetadata,
    ],
    ExchangeWithUpload[FileCollaborationConfig],
):
    """
    Read simple signal files and append confirmed signals on the local disk.
    """

    collab: FileCollaborationConfig

    @staticmethod
    def get_config_cls() -> t.Type[FileCollaborationConfig]:
        return FileCollaborationConfig

    @staticmethod
    def get_checkpoint_cls() -> t.Type[state.FetchCheckpointBase]:
        return state.FetchCheckpointBase

    @staticmethod
    def get_record_cls() -> t.Type[state.FetchedSignalMetadata]:
        return state.FetchedSignalMetadata

    @classmethod
    def for_collab(
        cls, collab: FileCollaborationConfig
    ) -> "LocalFileSignalExchangeAPI":
        return cls(collab)

    def fetch_iter(
        self,
        _supported_signal_types: t.Sequence[t.Type[SignalType]],
        checkpoint: t.Optional[state.TFetchCheckpoint],
    ) -> t.Iterator[_TypedDelta]:
        """Fetch the whole file"""
        path = Path(self.collab.filename)
        assert path.exists(), f"No such file {path}"
        assert path.is_file(), f"{path} is not a file (is it a dir?)"

        # TODO - Support things other than just one item per line
        with path.open("r") as f:
            lines = f.readlines()

        updates: t.Dict[t.Tuple[str, str], t.Optional[state.FetchedSignalMetadata]] = {}
        for line in lines:
            signal_type = self.collab.signal_type
            signal = line.strip()
            if signal_type is None:
                signal_type, _, signal = signal.partition(" ")
            if signal_type and signal:
                updates[signal_type, signal] = state.FetchedSignalMetadata()

        yield _TypedDelta(updates, state.FetchCheckpointBase())

    def report_opinion(
        self,
        s_type: t.Type[SignalType],
        signal: str,
        opinion: state.SignalOpinion,
    ) -> None:
        self.submit_opinion(self.collab, s_type, signal, opinion)

    def submit_opinion(
        self,
        collab: FileCollaborationConfig,
        s_type: t.Type[SignalType],
        signal: str,
        opinion: state.SignalOpinion,
    ) -> None:
        """
        Append an untagged positive opinion to this collaboration's existing file.

        Repeated appends of the same signal can create duplicate rows. The
        planned retraction operation will prune those rows; it is not
        implemented here.
        """
        if collab != self.collab:
            raise ValueError("Upload must target the configured collaboration")
        if (
            opinion.category != state.SignalOpinionCategory.POSITIVE_CLASS
            or opinion.tags
        ):
            raise NotImplementedError(
                "Local files accept only untagged positive opinions"
            )

        signal_type = s_type.get_name()
        if self.collab.signal_type is None:
            row = f"{signal_type} {signal}"
        elif self.collab.signal_type == signal_type:
            row = signal
        else:
            raise ValueError("Signal type does not match the configured file type")
        # The reader strips each line before parsing it.
        if not signal or row != row.strip() or "\n" in row or "\r" in row:
            raise ValueError("Signal cannot be represented as one local-file row")
        line = row + "\n"
        encoding = locale.getpreferredencoding(False)
        payload = line.encode(encoding)
        if payload.decode(encoding) != line:
            raise ValueError("Local-file encoding does not preserve the signal")

        # Open once in append mode without creating or truncating the file.
        with os.fdopen(
            os.open(self.collab.filename, os.O_RDWR | os.O_APPEND), "a+b"
        ) as f:
            if f.seek(0, os.SEEK_END):
                f.seek(-1, os.SEEK_END)
                if f.read(1) not in (b"\n", b"\r"):
                    payload = b"\n" + payload
            f.write(payload)
