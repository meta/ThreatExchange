# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
A solution that allows loading signals directly from a file.

This is useful if you don't have access to an API, but still have a list of
hashes from somewhere.

Writes never change the original file. They go in two files next to it, which
are only ever added to:
  <original>.uploads   `<signal type> <signal>` per line: our uploads
  <original>.feedback  `<signal type> <signal> <category>` per line, where
                       category is a SignalOpinionCategory name: ON_PLATFORM
                       (a match), POSITIVE_CLASS or NEGATIVE_CLASS (a review)

Our opinion on a signal is POSITIVE_CLASS if we uploaded it. Otherwise it's
the last review in the feedback file, or else ON_PLATFORM if it was matched.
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
from threatexchange.exchanges.helpers import SimpleFetchedSignalMetadata
from threatexchange.exchanges.write_api_mixins import (
    ExchangeWithMatchedOnPlatform,
    ExchangeWithReviewFeedback,
    ExchangeWithUpload,
)
from threatexchange.signal_type.signal_base import SignalType

# (signal type name, signal)
_Key = t.Tuple[str, str]
# Keys in file order (a dict as an ordered set)
_Keys = t.Dict[_Key, None]
_Feedback = t.List[t.Tuple[_Key, state.SignalOpinionCategory]]

_TypedDelta = state.FetchDelta[
    _Key,
    SimpleFetchedSignalMetadata,
    state.FetchCheckpointBase,
]

_FEEDBACK_CATEGORIES = {
    c.name: c
    for c in (
        state.SignalOpinionCategory.ON_PLATFORM,
        state.SignalOpinionCategory.POSITIVE_CLASS,
        state.SignalOpinionCategory.NEGATIVE_CLASS,
    )
}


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
        SimpleFetchedSignalMetadata,
    ],
    ExchangeWithUpload[FileCollaborationConfig],
    ExchangeWithMatchedOnPlatform[FileCollaborationConfig, _Key],
    ExchangeWithReviewFeedback[FileCollaborationConfig, _Key],
):
    """
    Read simple signal files, and record uploads and feedback next to them.
    """

    collab: FileCollaborationConfig

    @staticmethod
    def get_config_cls() -> t.Type[FileCollaborationConfig]:
        return FileCollaborationConfig

    @staticmethod
    def get_checkpoint_cls() -> t.Type[state.FetchCheckpointBase]:
        return state.FetchCheckpointBase

    @staticmethod
    def get_record_cls() -> t.Type[SimpleFetchedSignalMetadata]:
        return SimpleFetchedSignalMetadata

    @classmethod
    def for_collab(
        cls, collab: FileCollaborationConfig
    ) -> "LocalFileSignalExchangeAPI":
        return cls(collab)

    @staticmethod
    def uploads_path(collab: FileCollaborationConfig) -> Path:
        return Path(collab.filename + ".uploads")

    @staticmethod
    def feedback_path(collab: FileCollaborationConfig) -> Path:
        return Path(collab.filename + ".feedback")

    @classmethod
    def check_files(
        cls, collab: FileCollaborationConfig
    ) -> t.Tuple[_Keys, _Keys, _Feedback]:
        """
        Read all of a collab's files, raising ValueError if any is malformed.

        Missing files read as empty, though fetching needs the original.
        """
        return (
            cls._read_original(collab, strict=True),
            cls._read_uploads(collab),
            cls._read_feedback(collab),
        )

    def fetch_iter(
        self,
        _supported_signal_types: t.Sequence[t.Type[SignalType]],
        checkpoint: t.Optional[state.TFetchCheckpoint],
    ) -> t.Iterator[_TypedDelta]:
        """Fetch the whole file, with our uploads and feedback"""
        path = Path(self.collab.filename)
        assert path.exists(), f"No such file {path}"
        assert path.is_file(), f"{path} is not a file (is it a dir?)"

        original = self._read_original(self.collab, strict=False)
        uploads = self._read_uploads(self.collab)
        ours = _our_opinions(uploads, self._read_feedback(self.collab))

        updates: t.Dict[_Key, t.Optional[SimpleFetchedSignalMetadata]] = {}
        # Keep file order, which decides the order of bank content
        for key in {**original, **uploads}:
            opinions = []
            if key in original:
                opinions.append(
                    state.SignalOpinion(
                        False, state.SignalOpinionCategory.INVESTIGATION_SEED, set()
                    )
                )
            if key in ours:
                opinions.append(state.SignalOpinion(True, ours[key], set()))
            updates[key] = SimpleFetchedSignalMetadata(opinions)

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
        """Upload a signal: add it to the uploads file, if it isn't there yet"""
        self._check_collab(collab)
        if (
            opinion.category != state.SignalOpinionCategory.POSITIVE_CLASS
            or opinion.tags
        ):
            raise NotImplementedError(
                "Local files accept only untagged positive opinions"
            )
        signal_type = s_type.get_name()
        if self.collab.signal_type not in (None, signal_type):
            raise ValueError("Signal type does not match the configured file type")
        _check_signal(signal)
        s_type.validate_signal_str(signal)
        key = (signal_type, signal)
        _, uploads, _ = self.check_files(collab)
        if key not in uploads:
            _append_row(self.uploads_path(collab), f"{signal_type} {signal}")

    def submit_matched(
        self, collab: FileCollaborationConfig, matched_record_key: _Key
    ) -> None:
        """Record a match, unless the signal already has feedback"""
        self._submit_feedback(
            collab, matched_record_key, state.SignalOpinionCategory.ON_PLATFORM
        )

    def submit_review_feedback(
        self,
        collab: FileCollaborationConfig,
        matched_record_key: _Key,
        review_result: t.Literal[
            state.SignalOpinionCategory.POSITIVE_CLASS,
            state.SignalOpinionCategory.NEGATIVE_CLASS,
        ],
    ) -> None:
        """Record a review. It doesn't change our opinion of our uploads."""
        self._submit_feedback(collab, matched_record_key, review_result)

    def _submit_feedback(
        self,
        collab: FileCollaborationConfig,
        key: _Key,
        category: state.SignalOpinionCategory,
    ) -> None:
        self._check_collab(collab)
        if category.name not in _FEEDBACK_CATEGORIES:
            raise ValueError(f"Local files can't record {category.name} feedback")
        signal_type, signal = key
        _check_signal(signal)
        original, uploads, feedback = self.check_files(collab)
        if key not in original and key not in uploads:
            raise ValueError("No such signal in this collaboration's files")
        current = _our_opinions((), feedback).get(key)
        if current == category or (
            current is not None and category == state.SignalOpinionCategory.ON_PLATFORM
        ):
            return  # Already recorded, or a match after a review
        _append_row(
            self.feedback_path(collab), f"{signal_type} {signal} {category.name}"
        )

    def _check_collab(self, collab: FileCollaborationConfig) -> None:
        if collab != self.collab:
            raise ValueError("Writes must target the configured collaboration")

    @staticmethod
    def _read_original(collab: FileCollaborationConfig, strict: bool) -> _Keys:
        """
        Read the original file.

        When not strict, skip lines that don't parse, as fetch always has.
        """
        ret: _Keys = {}
        for n, line in _lines(Path(collab.filename)):
            signal_type = collab.signal_type
            signal = line
            if signal_type is None:
                signal_type, _, signal = line.partition(" ")
            if signal_type and signal:
                ret[signal_type, signal] = None
            elif strict:
                raise ValueError(
                    f"{collab.filename}:{n}: expected `<signal type> <signal>`"
                )
        return ret

    @classmethod
    def _read_uploads(cls, collab: FileCollaborationConfig) -> _Keys:
        path = cls.uploads_path(collab)
        ret: _Keys = {}
        for n, line in _lines(path):
            signal_type, _, signal = line.partition(" ")
            if not signal_type or not signal:
                raise ValueError(f"{path}:{n}: expected `<signal type> <signal>`")
            ret[signal_type, signal] = None
        return ret

    @classmethod
    def _read_feedback(cls, collab: FileCollaborationConfig) -> _Feedback:
        path = cls.feedback_path(collab)
        ret: _Feedback = []
        for n, line in _lines(path):
            rest, _, category_name = line.rpartition(" ")
            signal_type, _, signal = rest.partition(" ")
            category = _FEEDBACK_CATEGORIES.get(category_name)
            if not signal_type or not signal or category is None:
                raise ValueError(
                    f"{path}:{n}: expected `<signal type> <signal> <category>`, "
                    f"with category one of {', '.join(_FEEDBACK_CATEGORIES)}"
                )
            ret.append(((signal_type, signal), category))
        return ret


def _our_opinions(
    uploads: t.Collection[_Key],
    feedback: _Feedback,
) -> t.Dict[_Key, state.SignalOpinionCategory]:
    """
    Our opinion of each signal: uploads beat reviews, which beat matches.

    A later review replaces an earlier one.
    """
    ret: t.Dict[_Key, state.SignalOpinionCategory] = {}
    for key, category in feedback:
        if category != state.SignalOpinionCategory.ON_PLATFORM or key not in ret:
            ret[key] = category
    for key in uploads:
        ret[key] = state.SignalOpinionCategory.POSITIVE_CLASS
    return ret


def _lines(path: Path) -> t.Iterator[t.Tuple[int, str]]:
    """The stripped, non-blank lines of a file (none if it's missing)"""
    if not path.exists():
        return
    with path.open("r") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if line:
                yield n, line


def _check_signal(signal: str) -> None:
    # The readers strip each line before parsing it.
    if not signal or signal != signal.strip() or "\n" in signal or "\r" in signal:
        raise ValueError("Signal cannot be represented as one local-file row")


def _append_row(path: Path, row: str) -> None:
    """Add a row to a file, creating it if needed"""
    line = row + "\n"
    encoding = locale.getpreferredencoding(False)
    payload = line.encode(encoding)
    if payload.decode(encoding) != line:
        raise ValueError("Local-file encoding does not preserve the signal")

    # Open once in append mode without truncating the file.
    with os.fdopen(
        os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o644), "a+b"
    ) as f:
        if f.seek(0, os.SEEK_END):
            f.seek(-1, os.SEEK_END)
            if f.read(1) not in (b"\n", b"\r"):
                payload = b"\n" + payload
        f.write(payload)
