# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
from pathlib import Path

import pytest

from threatexchange.exchanges.fetch_state import (
    AggregateSignalOpinionCategory,
    SignalOpinion,
    SignalOpinionCategory,
)
from threatexchange.exchanges.helpers import SimpleFetchedSignalMetadata
from threatexchange.exchanges.impl.file_api import (
    FileCollaborationConfig,
    LocalFileSignalExchangeAPI,
)
from threatexchange.exchanges.write_api_mixins import (
    ExchangeRecordRef,
    ExchangeWithMatchedOnPlatform,
    ExchangeWithReviewFeedback,
    ExchangeWithUpload,
)
from threatexchange.signal_type.raw_text import RawTextSignal

KIND = RawTextSignal.get_name()
POSITIVE: t.Final = SignalOpinionCategory.POSITIVE_CLASS
NEGATIVE: t.Final = SignalOpinionCategory.NEGATIVE_CLASS


def _confirmed() -> SignalOpinion:
    return SignalOpinion(True, SignalOpinionCategory.POSITIVE_CLASS, set())


def _ref(
    key: t.Tuple[str, str],
) -> ExchangeRecordRef[t.Tuple[str, str], SimpleFetchedSignalMetadata]:
    """A matched record. Local files only use its key."""
    return ExchangeRecordRef(key, SimpleFetchedSignalMetadata([]), [RawTextSignal])


def _exchange(
    path: Path, configured_type: t.Optional[str] = None
) -> LocalFileSignalExchangeAPI:
    collab = FileCollaborationConfig(
        name="test",
        api=LocalFileSignalExchangeAPI.get_name(),
        filename=str(path),
        signal_type=configured_type,
    )
    return LocalFileSignalExchangeAPI.for_collab(collab)


def _fetch(
    exchange: LocalFileSignalExchangeAPI,
) -> t.Dict[t.Tuple[str, str], t.List[t.Tuple[bool, SignalOpinionCategory]]]:
    """Each fetched signal's opinions, as (is_mine, category)"""
    updates = next(exchange.fetch_iter([RawTextSignal], None)).updates
    return {
        k: [(o.is_mine, o.category) for o in v.get_as_opinions()]
        for k, v in updates.items()
        if v is not None
    }


def _seed() -> t.Tuple[bool, SignalOpinionCategory]:
    return (False, SignalOpinionCategory.INVESTIGATION_SEED)


@pytest.mark.parametrize("configured_type", [None, KIND])
def test_upload_goes_to_uploads_file(
    tmp_path: Path, configured_type: t.Optional[str]
) -> None:
    path = tmp_path / "signals.txt"
    initial = b"existing signal" if configured_type else b"raw_text existing signal"
    path.write_bytes(initial)
    exchange = _exchange(path, configured_type)
    upload: ExchangeWithUpload = exchange

    # Rows have no ids
    assert upload.submit_opinion(RawTextSignal, "new signal", _confirmed()) is None
    upload.submit_opinion(RawTextSignal, "other signal", _confirmed())
    # Exact repeats aren't written again
    upload.submit_opinion(RawTextSignal, "new signal", _confirmed())
    # An upload of a signal in the original file is still ours
    upload.submit_opinion(RawTextSignal, "existing signal", _confirmed())

    assert path.read_bytes() == initial
    # Always with the type, even if the collab has one
    assert (tmp_path / "signals.txt.uploads").read_text() == (
        "raw_text new signal\nraw_text other signal\nraw_text existing signal\n"
    )
    assert _fetch(exchange) == {
        (KIND, "existing signal"): [_seed(), (True, POSITIVE)],
        (KIND, "new signal"): [(True, POSITIVE)],
        (KIND, "other signal"): [(True, POSITIVE)],
    }


def test_can_upload_only_the_configured_type(tmp_path: Path) -> None:
    path = tmp_path / "signals.txt"
    assert _exchange(path, None).can_upload(RawTextSignal)
    assert _exchange(path, KIND).can_upload(RawTextSignal)
    assert not _exchange(path, "pdq").can_upload(RawTextSignal)


@pytest.mark.parametrize("ending", [b"", b"\n", b"\r\n"])
def test_append_after_any_line_ending(tmp_path: Path, ending: bytes) -> None:
    path = tmp_path / "signals.txt"
    path.touch()
    uploads = tmp_path / "signals.txt.uploads"
    initial = b"raw_text existing" + ending
    uploads.write_bytes(initial)

    _exchange(path).submit_opinion(RawTextSignal, "new", _confirmed())

    separator = b"\n" if ending == b"" else b""
    assert uploads.read_bytes() == initial + separator + b"raw_text new\n"


def test_feedback(tmp_path: Path) -> None:
    path = tmp_path / "signals.txt"
    path.write_text("raw_text a\nraw_text b\nraw_text c\nraw_text has space\n")
    exchange = _exchange(path)
    matched: ExchangeWithMatchedOnPlatform[t.Any, t.Any] = exchange
    reviewed: ExchangeWithReviewFeedback[t.Any, t.Any] = exchange
    exchange.submit_opinion(RawTextSignal, "uploaded", _confirmed())

    # A match, then a review that replaces it
    matched.submit_matched(_ref((KIND, "a")))
    matched.submit_matched(_ref((KIND, "a")))  # not written again
    reviewed.submit_review_feedback(_ref((KIND, "a")), NEGATIVE)
    # A review isn't replaced by a match, but is by another review
    reviewed.submit_review_feedback(_ref((KIND, "b")), NEGATIVE)
    matched.submit_matched(_ref((KIND, "b")))  # not written
    reviewed.submit_review_feedback(_ref((KIND, "b")), POSITIVE)
    # Only a match
    matched.submit_matched(_ref((KIND, "has space")))
    # Uploads beat reviews
    reviewed.submit_review_feedback(_ref((KIND, "uploaded")), NEGATIVE)

    assert (tmp_path / "signals.txt.feedback").read_text() == (
        "raw_text a ON_PLATFORM\n"
        "raw_text a NEGATIVE_CLASS\n"
        "raw_text b NEGATIVE_CLASS\n"
        "raw_text b POSITIVE_CLASS\n"
        "raw_text has space ON_PLATFORM\n"
        "raw_text uploaded NEGATIVE_CLASS\n"
    )
    fetched = _fetch(exchange)
    assert fetched == {
        (KIND, "a"): [_seed(), (True, NEGATIVE)],
        (KIND, "b"): [_seed(), (True, POSITIVE)],
        (KIND, "c"): [_seed()],
        (KIND, "has space"): [_seed(), (True, SignalOpinionCategory.ON_PLATFORM)],
        (KIND, "uploaded"): [(True, POSITIVE)],
    }
    # A match alone doesn't change what a signal is thought to be
    record = next(exchange.fetch_iter([], None)).updates[KIND, "has space"]
    assert record is not None
    assert (
        record.get_as_aggregate_opinion().category
        == AggregateSignalOpinionCategory.INVESTIGATION_SEED
    )


def test_feedback_needs_a_known_signal(tmp_path: Path) -> None:
    path = tmp_path / "signals.txt"
    path.write_text("raw_text a\n")
    exchange = _exchange(path)

    with pytest.raises(ValueError, match="No such signal"):
        exchange.submit_matched(_ref((KIND, "b")))
    with pytest.raises(ValueError, match="No such signal"):
        exchange.submit_review_feedback(_ref(("pdq", "a")), POSITIVE)
    # Feedback in the file for an unknown signal is ignored
    (tmp_path / "signals.txt.feedback").write_text("raw_text b POSITIVE_CLASS\n")
    assert _fetch(exchange) == {(KIND, "a"): [_seed()]}


@pytest.mark.parametrize(
    ("suffix", "content"),
    [
        ("", "no_signal_type_or_signal\n"),
        (".uploads", "raw_text\n"),
        (".feedback", "raw_text a\n"),
        (".feedback", "raw_text a SEEN\n"),
        (".feedback", "raw_text a INVESTIGATION_SEED\n"),
        (".feedback", "raw_text POSITIVE_CLASS\n"),
    ],
)
def test_malformed_files_block_writes(
    tmp_path: Path, suffix: str, content: str
) -> None:
    path = tmp_path / "signals.txt"
    path.write_text("raw_text a\n")
    bad = tmp_path / f"signals.txt{suffix}"
    bad.write_text(bad.read_text() + content if bad.exists() else content)
    files = {p: p.read_bytes() for p in tmp_path.iterdir()}
    exchange = _exchange(path)

    with pytest.raises(ValueError, match=":"):
        LocalFileSignalExchangeAPI.check_files(exchange.collab)
    with pytest.raises(ValueError):
        exchange.submit_opinion(RawTextSignal, "b", _confirmed())
    with pytest.raises(ValueError):
        exchange.submit_matched(_ref((KIND, "a")))
    with pytest.raises(ValueError):
        exchange.submit_review_feedback(_ref((KIND, "a")), POSITIVE)

    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == files


def test_check_files_allows_missing_files(tmp_path: Path) -> None:
    exchange = _exchange(tmp_path / "missing.txt")
    LocalFileSignalExchangeAPI.check_files(exchange.collab)


@pytest.mark.parametrize(
    "opinion",
    [
        SignalOpinion(True, SignalOpinionCategory.NEGATIVE_CLASS, set()),
        SignalOpinion(True, SignalOpinionCategory.INVESTIGATION_SEED, set()),
        SignalOpinion(True, SignalOpinionCategory.POSITIVE_CLASS, {"test tag"}),
    ],
)
def test_unsupported_opinion_leaves_file_unchanged(
    tmp_path: Path, opinion: SignalOpinion
) -> None:
    path = tmp_path / "signals.txt"
    initial = b"raw_text existing signal"
    path.write_bytes(initial)
    collab = FileCollaborationConfig(
        name="test", api=LocalFileSignalExchangeAPI.get_name(), filename=str(path)
    )
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)

    with pytest.raises(NotImplementedError, match="untagged positive opinions"):
        exchange.submit_opinion(RawTextSignal, "new signal", opinion)

    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == initial


@pytest.mark.parametrize(
    ("configured_type", "signal"),
    [
        (None, ""),
        (None, "trailing space "),
        (None, "first line\nsecond line"),
        (None, "first line\rsecond line"),
        (RawTextSignal.get_name(), " leading space"),
        ("pdq", "text signal"),
    ],
)
def test_unrepresentable_row_leaves_file_unchanged(
    tmp_path: Path, configured_type: str | None, signal: str
) -> None:
    path = tmp_path / "signals.txt"
    path.touch()
    collab = FileCollaborationConfig(
        name="test",
        api=LocalFileSignalExchangeAPI.get_name(),
        filename=str(path),
        signal_type=configured_type,
    )
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)

    with pytest.raises(ValueError):
        exchange.submit_opinion(RawTextSignal, signal, _confirmed())

    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == b""


def test_append_rejects_lossy_encoding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("locale.getpreferredencoding", lambda _setlocale: "cp932")
    path = tmp_path / "signals.txt"
    path.touch()
    collab = FileCollaborationConfig(
        name="test", api=LocalFileSignalExchangeAPI.get_name(), filename=str(path)
    )
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)

    with pytest.raises(ValueError, match="encoding does not preserve"):
        exchange.submit_opinion(RawTextSignal, "1〜3", _confirmed())

    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == b""
