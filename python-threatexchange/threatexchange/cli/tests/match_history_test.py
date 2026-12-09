# Copyright (c) Meta Platforms, Inc. and affiliates.

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from threatexchange.cli.history_store import FileHistoryStore
from threatexchange.cli.match_cmd import _capture_hash
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.content_type.content_base import RotationType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.signal_base import TrivialSignalTypeIndex
from threatexchange.signal_type.url_md5 import UrlMD5Signal
from threatexchange.storage.interfaces import HistoryRecord, SourceHashes, TypedHash


def _read_saved_match(
    cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> HistoryRecord:
    id_lines = [
        line.removeprefix("Match ID: ")
        for line in capsys.readouterr().err.splitlines()
        if line.startswith("Match ID: ")
    ]
    assert len(id_lines) == 1
    record = FileHistoryStore.init(10, state_dir=cli._state_dir).get(id_lines[0])
    assert record is not None
    return record


def test_match_saves_hashes_by_source_in_invocation_order(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "inputs").mkdir()
    (tmp_path / "inputs" / "empty.bin").write_bytes(b"")
    file_arg = "./inputs//empty.bin"
    url_arg = "https://example.invalid/a%20b?key=1&key=2#fragment"
    downloaded = b"synthetic response body"
    stdin = b"synthetic stdin body"
    get = Mock(return_value=Mock(content=downloaded))
    monkeypatch.setattr("threatexchange.cli.helpers.requests.get", get)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))

    output = te_cli.cli_call("match", "video", file_arg, url_arg, "-")
    get.assert_called_once_with(url_arg, allow_redirects=True)
    assert output.splitlines() == [
        "video_md5 - (Sample Signals) INVESTIGATION_SEED",
        "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
    ]
    record = _read_saved_match(te_cli, capsys)

    def hashes(data: bytes) -> tuple[TypedHash, ...]:
        return (
            TypedHash("video_md5", hashlib.md5(data).hexdigest()),
            TypedHash("video_sha256", hashlib.sha256(data).hexdigest()),
        )

    assert record.sources == (
        SourceHashes("file", file_arg, hashes(b"")),
        SourceHashes("url", url_arg, hashes(downloaded)),
        SourceHashes("stdin", "stdin", hashes(stdin)),
    )
    assert FileHistoryStore.init(10, state_dir=tmp_path).list(10) == [record]


def test_precomputed_inline_hashes_keep_row_order_and_duplicates(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    md5 = VideoMD5Signal.get_examples()[0]
    sha256 = VideoSHA256Signal.get_examples()[0]
    rows = f"video_sha256 {sha256}\nvideo_md5 {md5}\nvideo_sha256 {sha256}"
    output = te_cli.cli_call("match", "-H", "video", "--", rows)
    assert output.splitlines() == [
        "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
        "video_md5 - (Sample Signals) INVESTIGATION_SEED",
    ]
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes(
            "inline",
            "inline",
            (
                TypedHash("video_sha256", sha256),
                TypedHash("video_md5", md5),
                TypedHash("video_sha256", sha256),
            ),
        ),
    )


def test_raw_text_matches_without_saving_the_query_text(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    query = RawTextSignal.get_examples()[0]
    output = te_cli.cli_call("match", "-S", "raw_text", "text", "--", query)
    assert output.startswith("raw_text ")
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("inline", "inline", ()),
    )
    data = json.loads((te_cli._state_dir / "history" / "records.json").read_text())
    assert query not in json.dumps(data)


def test_piped_stdin_prints_id_before_result_rows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TX_STATEDIR", str(tmp_path))
    md5 = VideoMD5Signal.get_examples()[0]
    result = subprocess.run(
        [sys.executable, "-m", "threatexchange.cli.main", "match", "-H", "video", "-"],
        input=f"video_md5 {md5}\n",
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
        timeout=20,
    )
    id_line, only_row = result.stdout.splitlines()[-2:]
    assert id_line.startswith("Match ID: ")
    assert only_row == "video_md5 - (Sample Signals) INVESTIGATION_SEED"
    store = FileHistoryStore.init(10, state_dir=tmp_path)
    assert store.list(10) == [
        HistoryRecord(
            (SourceHashes("stdin", "stdin", (TypedHash("video_md5", md5),)),),
            id_line.removeprefix("Match ID: "),
        )
    ]


def test_generated_rotation_hashes_are_saved_even_without_hits(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = tmp_path / "synthetic.jpg"
    source.write_bytes(b"synthetic image")
    monkeypatch.setattr(
        PhotoContent,
        "all_simple_rotations",
        lambda _: {
            RotationType.ORIGINAL: b"original",
            RotationType.ROTATE90: b"rotation",
        },
    )
    hash_value = "0" * 64
    hasher = Mock(side_effect=("", hash_value))
    monkeypatch.setattr(PdqSignal, "hash_from_file", hasher)
    assert not te_cli.cli_call("match", "-R", "-S", "pdq", "photo", str(source))
    assert hasher.call_count == 2
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("file", str(source), (TypedHash("pdq", hash_value),)),
    )


def test_vpdq_capture_accepts_scientific_notation_without_native_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(PdqSignal, "get_name", lambda: "vpdq")
    digest = "a" * 64
    value = json.dumps([f"{digest},100,{1200.0:.3}", f"{digest},99,0.125"])
    hashes: list[TypedHash] = []
    _capture_hash(hashes, PdqSignal, value)
    _capture_hash(hashes, PdqSignal, json.dumps([f"{digest},100,raw source text"]))
    assert hashes == [TypedHash("vpdq", value)]


def test_history_write_failure_does_not_hide_results(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    history = te_cli._state_dir / "history" / "records.json"
    history.parent.mkdir()
    history.write_text("{")
    md5 = VideoMD5Signal.get_examples()[0]
    output = te_cli.cli_call("match", "-H", "-S", "video_md5", "video", "--", md5)
    assert output == "video_md5 - (Sample Signals) INVESTIGATION_SEED\n"
    stderr = capsys.readouterr().err
    assert "Unable to save match history\n" in stderr
    assert "Match ID: " not in stderr
    assert history.read_text() == "{"


def test_permissive_precomputed_parser_does_not_save_raw_text(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    hash_value = UrlMD5Signal.get_examples()[0]
    rows = f"arbitrary text accepted by the matcher\n{hash_value}"
    output = te_cli.cli_call("match", "-H", "url", "--", rows)
    assert output == "url_md5 - (Sample Signals) INVESTIGATION_SEED\n"
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("inline", "inline", (TypedHash("url_md5", hash_value),)),
    )


def test_ocr_signal_matches_without_saving_extracted_text(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pytest.importorskip("pytesseract")
    from threatexchange.extensions.pdq_ocr.pdq_ocr import PdqOcrSignal

    # The extension does not supply its own index. Use the exact-match index
    # to exercise capture with the extension's real composite hash format.
    monkeypatch.setattr(PdqOcrSignal, "get_index_cls", lambda: TrivialSignalTypeIndex)
    te_cli.cli_call(
        "tx", "config", "extensions", "add", "threatexchange.extensions.pdq_ocr"
    )
    source = tmp_path / "synthetic.jpg"
    source.write_bytes(b"synthetic image")
    signal = PdqOcrSignal.get_examples()[0]
    monkeypatch.setattr(PdqOcrSignal, "hash_from_file", Mock(return_value=signal))
    output = te_cli.cli_call("match", "-S", "pdq_ocr", "photo", str(source))
    assert output.startswith("pdq_ocr ")
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("file", str(source), ()),
    )


def test_row_formatting_failure_does_not_record_partial_query(
    te_cli: ThreatExchangeCLIE2eHelper, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_formatting(_metadata: FetchedSignalMetadata) -> str:
        raise ValueError("synthetic formatting failure")

    monkeypatch.setattr(FetchedSignalMetadata, "__str__", fail_formatting)
    md5 = VideoMD5Signal.get_examples()[0]
    with pytest.raises(ValueError, match="synthetic formatting failure"):
        te_cli.cli_call("match", "-H", "-S", "video_md5", "video", "--", md5)
    assert FileHistoryStore.init(10, state_dir=te_cli._state_dir).list(10) == []


def test_invalid_hash_does_not_record_partial_query(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    md5 = VideoMD5Signal.get_examples()[0]
    te_cli.assert_cli_usage_error(
        ("match", "-H", "video", "--", f"video_md5 {md5}\nvideo_sha256 {md5}"),
        "is not a valid hash for video_sha256",
    )
    assert "Match ID: " not in capsys.readouterr().err
    assert FileHistoryStore.init(10, state_dir=te_cli._state_dir).list(10) == []
