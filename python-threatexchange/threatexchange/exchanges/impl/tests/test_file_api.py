# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

import pytest

from threatexchange.exchanges.fetch_state import SignalOpinion, SignalOpinionCategory
from threatexchange.exchanges.impl.file_api import (
    FileCollaborationConfig,
    LocalFileSignalExchangeAPI,
)
from threatexchange.exchanges.write_api_mixins import ExchangeWithUpload
from threatexchange.signal_type.raw_text import RawTextSignal


def _confirmed() -> SignalOpinion:
    return SignalOpinion(True, SignalOpinionCategory.POSITIVE_CLASS, set())


@pytest.mark.parametrize("configured_type", [None, RawTextSignal.get_name()])
@pytest.mark.parametrize("ending", [None, b"", b"\n", b"\r\n"])
def test_append_and_fetch(
    tmp_path: Path, configured_type: str | None, ending: bytes | None
) -> None:
    path = tmp_path / "signals.txt"
    kind = RawTextSignal.get_name()
    prefix = b"" if configured_type else f"{kind} ".encode()
    initial = b"" if ending is None else prefix + b"existing signal" + ending
    path.write_bytes(initial)
    collab = FileCollaborationConfig(
        name="test", filename=str(path), signal_type=configured_type
    )
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)
    upload: ExchangeWithUpload[FileCollaborationConfig] = exchange

    upload.submit_opinion(collab, RawTextSignal, "new signal", _confirmed())
    exchange.report_opinion(RawTextSignal, "legacy signal", _confirmed())

    separator = b"\n" if ending == b"" else b""
    assert path.read_bytes() == (
        initial + separator + prefix + b"new signal\n" + prefix + b"legacy signal\n"
    )
    expected = {(kind, "new signal"), (kind, "legacy signal")}
    if ending is not None:
        expected.add((kind, "existing signal"))
    assert next(exchange.fetch_iter([RawTextSignal], None)).updates.keys() == expected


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
    collab = FileCollaborationConfig(name="test", filename=str(path))
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)

    with pytest.raises(NotImplementedError, match="untagged positive opinions"):
        exchange.report_opinion(RawTextSignal, "new signal", opinion)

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
        name="test", filename=str(path), signal_type=configured_type
    )
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)

    with pytest.raises(ValueError):
        exchange.submit_opinion(collab, RawTextSignal, signal, _confirmed())

    assert path.read_bytes() == b""


def test_append_rejects_lossy_encoding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("locale.getpreferredencoding", lambda _setlocale: "cp932")
    path = tmp_path / "signals.txt"
    path.touch()
    collab = FileCollaborationConfig(name="test", filename=str(path))
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)

    with pytest.raises(ValueError, match="encoding does not preserve"):
        exchange.submit_opinion(collab, RawTextSignal, "1〜3", _confirmed())

    assert path.read_bytes() == b""


def test_upload_rejects_a_different_collaboration(tmp_path: Path) -> None:
    configured_path = tmp_path / "configured.txt"
    other_path = tmp_path / "other.txt"
    configured_path.touch()
    other_path.touch()
    collab = FileCollaborationConfig(name="test", filename=str(configured_path))
    other = FileCollaborationConfig(name="other", filename=str(other_path))
    exchange = LocalFileSignalExchangeAPI.for_collab(collab)

    with pytest.raises(ValueError, match="configured collaboration"):
        exchange.submit_opinion(other, RawTextSignal, "new signal", _confirmed())

    assert configured_path.read_bytes() == other_path.read_bytes() == b""
