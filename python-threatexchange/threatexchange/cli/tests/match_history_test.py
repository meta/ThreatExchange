# Copyright (c) Meta Platforms, Inc. and affiliates.

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.history_store import FileHistoryStore
from threatexchange.cli.main import inner_main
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


def _read_saved_matches(
    cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    count: int = 1,
) -> list[HistoryRecord]:
    store = FileHistoryStore.init(10, state_dir=cli._state_dir)
    records = store.list(count)[::-1]
    assert len(records) == count
    assert capsys.readouterr().err.splitlines()[-count:] == [
        record.id for record in records
    ]
    return records


def _read_saved_match(
    cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> HistoryRecord:
    (record,) = _read_saved_matches(cli, capsys)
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
    records = _read_saved_matches(te_cli, capsys, count=3)

    def hashes(data: bytes) -> tuple[TypedHash, ...]:
        return (
            TypedHash("video_md5", hashlib.md5(data).hexdigest()),
            TypedHash("video_sha256", hashlib.sha256(data).hexdigest()),
        )

    assert [record.sources for record in records] == [
        (SourceHashes("file", file_arg, hashes(b"")),),
        (SourceHashes("url", url_arg, hashes(downloaded)),),
        (SourceHashes("stdin", "stdin", hashes(stdin)),),
    ]


def test_five_files_return_five_ids_and_one_snapshot_write(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    files = [tmp_path / f"sample-{index}.bin" for index in range(5)]
    for path in files:
        path.write_bytes(b"")
    from threatexchange.utils import dataclass_json

    dump = Mock(wraps=dataclass_json.dataclass_dump)
    te_cli.cli_call("tx", "fetch")
    monkeypatch.setattr(dataclass_json, "dataclass_dump", dump)
    output = te_cli.cli_call("match", "video", *(str(path) for path in files))
    assert (
        output.splitlines()
        == [
            "video_md5 - (Sample Signals) INVESTIGATION_SEED",
            "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
        ]
        * 5
    )
    records = _read_saved_matches(te_cli, capsys, count=5)
    expected = (
        TypedHash("video_md5", hashlib.md5(b"").hexdigest()),
        TypedHash("video_sha256", hashlib.sha256(b"").hexdigest()),
    )
    assert [record.sources for record in records] == [
        (SourceHashes("file", str(path), expected),) for path in files
    ]
    assert len({record.id for record in records}) == 5
    dump.assert_called_once()


def test_match_prints_ids_on_stderr_even_for_a_file_without_matches(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    unmatched = tmp_path / "first.mp4"
    unmatched.write_bytes(b"synthetic video without matches")
    matched = tmp_path / "second.mp4"
    matched.write_bytes(b"")
    te_cli.cli_call("tx", "fetch")
    capsys.readouterr()

    inner_main(["match", "video", str(unmatched), str(matched)], state_dir=tmp_path)

    captured = capsys.readouterr()
    assert captured.out == (
        "video_md5 - (Sample Signals) INVESTIGATION_SEED\n"
        "video_sha256 - (Sample Signals) INVESTIGATION_SEED\n"
    )
    store = FileHistoryStore.init(10, state_dir=tmp_path)
    first, second = store.list(10)[::-1]
    assert [record.sources[0].reference for record in (first, second)] == [
        str(unmatched),
        str(matched),
    ]
    assert first.id != second.id
    assert captured.err == f"{first.id}\n{second.id}\n"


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
    monkeypatch.setenv("TX_VERBOSE", "0")
    inner_main(["fetch"], state_dir=tmp_path)
    md5 = VideoMD5Signal.get_examples()[0]
    sha256 = VideoSHA256Signal.get_examples()[0]
    hashes = [TypedHash("video_md5", md5), TypedHash("video_sha256", sha256)] * 5
    result = subprocess.run(
        [sys.executable, "-m", "threatexchange.cli.main", "match", "-H", "video", "-"],
        input="\n\n".join(f"{hash.signal_type} {hash.value}" for hash in hashes),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
        timeout=20,
    )
    store = FileHistoryStore.init(10, state_dir=tmp_path)
    records = store.list(10)[::-1]
    assert [record.sources for record in records] == [
        (SourceHashes("stdin", "stdin", (hash,)),) for hash in hashes
    ]
    assert len({record.id for record in records}) == len(hashes)
    assert result.stdout == (
        "".join(f"{record.id}\n" for record in records)
        + "video_md5 - (Sample Signals) INVESTIGATION_SEED\n"
        + "video_sha256 - (Sample Signals) INVESTIGATION_SEED\n"
    )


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


def test_extension_uses_validated_hash_without_reparsing(
    te_cli: ThreatExchangeCLIE2eHelper,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pytest.importorskip("tlsh")
    from threatexchange.extensions.tlsh.text_tlsh import TextTLSHSignal

    value = next(hash for hash in TextTLSHSignal.get_examples() if hash)
    monkeypatch.setattr(TextTLSHSignal, "get_index_cls", lambda: TrivialSignalTypeIndex)
    te_cli.cli_call(
        "tx", "config", "extensions", "add", "threatexchange.extensions.tlsh"
    )
    te_cli.cli_call("tx", "fetch")
    validate = Mock(wraps=TextTLSHSignal.validate_signal_str)
    monkeypatch.setattr(TextTLSHSignal, "validate_signal_str", validate)
    output = te_cli.cli_call("match", "-H", "text", "--", value)
    assert output.startswith("text_tlsh ")
    validate.assert_called_once_with(value)
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("inline", "inline", (TypedHash("text_tlsh", value),)),
    )


def test_extension_subclass_must_declare_its_own_history_opt_in(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from threatexchange.cli import main

    raw_text = "synthetic raw input"

    class CustomVideoSignal(VideoMD5Signal):
        @classmethod
        def hash_from_file(cls, path: Path) -> str:
            return path.read_text()

        @classmethod
        def validate_signal_str(cls, signal_str: str) -> str:
            return signal_str

    monkeypatch.setattr(
        main, "_DEFAULT_SIGNAL_TYPES", [*main._DEFAULT_SIGNAL_TYPES, CustomVideoSignal]
    )
    path = tmp_path / "sample.txt"
    path.write_text(raw_text)
    options = ("-S", CustomVideoSignal.get_name(), "video")
    assert not te_cli.cli_call("match", *options, str(path))
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("file", str(path), ()),
    )
    assert not te_cli.cli_call("match", "-H", *options, "--", raw_text)
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("inline", "inline", ()),
    )


def test_stdin_rows_without_an_index_still_get_ids(
    te_cli: ThreatExchangeCLIE2eHelper,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    te_cli.cli_call("tx", "fetch")
    te_cli.cli_call("tx", "dataset", "rebuild-indices", "--clear", "-s", "video_sha256")
    md5 = VideoMD5Signal.get_examples()[0]
    rows = f"video_sha256 not-used\nvideo_md5 {md5}\n".encode()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(rows)))
    output = te_cli.cli_call("match", "-H", "video", "-")
    assert output == "video_md5 - (Sample Signals) INVESTIGATION_SEED\n"
    records = _read_saved_matches(te_cli, capsys, count=2)
    assert [record.sources for record in records] == [
        (SourceHashes("stdin", "stdin", ()),),
        (SourceHashes("stdin", "stdin", (TypedHash("video_md5", md5),)),),
    ]

    sha256 = VideoSHA256Signal.get_examples()[0]
    selected_rows = f"{sha256}\n\nvideo_sha256 {sha256}\n".encode()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(selected_rows)))
    assert te_cli.cli_call("match", "-H", "-S", "video_sha256", "video", "-") == ""
    store = FileHistoryStore.init(10, state_dir=te_cli._state_dir)
    latest = store.list(2)[::-1]
    assert [record.sources for record in latest] == [
        (SourceHashes("stdin", "stdin", ()),)
    ] * 2
    assert len({record.id for record in store.list(10)}) == 4
    assert capsys.readouterr().err.splitlines()[-3:] == [
        *(record.id for record in latest),
        "No data to match against",
    ]


def test_history_write_failure_does_not_hide_results(
    te_cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    history = te_cli._state_dir / "history" / "records.json"
    history.parent.mkdir()
    history.write_text("{")
    te_cli.cli_call("tx", "fetch")
    capsys.readouterr()
    md5 = VideoMD5Signal.get_examples()[0]
    args = ["match", "-H", "-S", "video_md5", "video", "--", md5]
    monkeypatch.setattr(sys, "argv", ["tx", *args])
    inner_main(args, state_dir=te_cli._state_dir)
    captured = capsys.readouterr()
    assert captured.out == "video_md5 - (Sample Signals) INVESTIGATION_SEED\n"
    assert captured.err == "Unable to save match history\n"
    assert history.read_text() == "{"


def test_permissive_precomputed_parser_does_not_save_raw_text(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    hash_value = UrlMD5Signal.get_examples()[0]
    rows = f"arbitrary text accepted by the matcher\n{hash_value}"
    output = te_cli.cli_call("match", "-H", "url", "--", rows)
    assert output == "url_md5 - (Sample Signals) INVESTIGATION_SEED\n"
    assert _read_saved_match(te_cli, capsys).sources == (
        SourceHashes("inline", "inline", ()),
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
    te_cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    te_cli.cli_call("tx", "fetch")
    capsys.readouterr()
    md5 = VideoMD5Signal.get_examples()[0]
    args = ["match", "-H", "video", "--", f"video_md5 {md5}\nvideo_sha256 {md5}"]
    monkeypatch.setattr(sys, "argv", ["tx", *args])
    with pytest.raises(
        CommandError, match="is not a valid hash for video_sha256"
    ) as exc:
        inner_main(args, state_dir=te_cli._state_dir)
    assert exc.value.returncode == 2
    assert capsys.readouterr().err == ""
    assert FileHistoryStore.init(10, state_dir=te_cli._state_dir).list(10) == []
