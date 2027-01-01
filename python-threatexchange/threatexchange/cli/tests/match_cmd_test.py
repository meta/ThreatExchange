# Copyright (c) Meta Platforms, Inc. and affiliates.

import io
import pathlib
import tempfile
import os
import typing as t
from unittest.mock import MagicMock, call, patch
from PIL import Image
import pytest

from threatexchange.cli.helpers import parse_match_history_id
from threatexchange.cli.storage.sqlite_history_store import SqliteHistoryStore
from threatexchange.cli.storage.tests.store_test_helper import open_history_store
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    ThreatExchangeCLIE2eTest,
)
from threatexchange.content_type.content_base import RotationType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.url import URLSignal
from threatexchange.signal_type.trend_query import TrendQuerySignal
from threatexchange.signal_type.url_md5 import UrlMD5Signal
from threatexchange.storage.interfaces import SignalQueryHistoryRecord


class MatchCommandTest(ThreatExchangeCLIE2eTest):
    COMMON_CALL_ARGS = ("match",)
    PHOTO = str(
        pathlib.Path(
            __file__, "../../../../../pdq/data/bridge-mods/aaa-orig.jpg"
        ).resolve()
    )

    def test_file_noexst(self):
        self.assert_cli_usage_error(("text", "doesnt_exist.txt"))

    def test_match_file(self):
        with tempfile.NamedTemporaryFile() as fp:
            # Empty file matches sample MD5 and SHA256 for empty payload
            self.assert_cli_output(
                ("video", fp.name),
                [
                    "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                    "video_sha256 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                ],
            )

            (record,) = open_history_store(self._state_dir).list()
            assert record.content_type_name == "video"
            assert record.content_ref == str(pathlib.Path(fp.name).absolute())
            assert record.signal_type_name_to_signal == {
                "video_md5": "d41d8cd98f00b204e9800998ecf8427e",
                "video_sha256": (
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                ),
            }

    def test_hash(self):
        hash = VideoMD5Signal.get_examples()[0]
        self.assert_cli_output(
            ("-H", "--only-signal", "video_md5", "video", "--", hash),
            "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )
        assert open_history_store(self._state_dir).list() == []

    def test_invalid_hash(self):
        not_hash = "this is not an md5"
        self.assert_cli_usage_error(
            ("-H", "--only-signal", "video_md5", "video", "--", not_hash),
            f"{not_hash!r} from .* is not a valid hash for video_md5",
        )

    def test_hash_with_matching_prefix(self):
        # This is the "<signal type> <hash>" format that the hash command prints
        hash = VideoMD5Signal.get_examples()[0]
        self.assert_cli_output(
            ("-H", "--only-signal", "video_md5", "video", "--", f"video_md5 {hash}"),
            "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )

    def test_hash_with_mismatched_prefix(self):
        hash = VideoMD5Signal.get_examples()[0]
        self.assert_cli_usage_error(
            ("-H", "--only-signal", "video_md5", "video", "--", f"pdq {hash}"),
            "is not a valid hash for video_md5",
        )
        self.assert_cli_usage_error(
            ("-H", "--only-signal", "video_md5", "video", "--", f"video_sha256 {hash}"),
            "is not a valid hash for video_md5",
        )

    def test_hash_with_prefix_but_invalid_hash(self):
        for line in ("video_md5 this is not an md5", "video_md5"):
            self.assert_cli_usage_error(
                ("-H", "--only-signal", "video_md5", "video", "--", line),
                "is not a valid hash for video_md5",
            )

    def test_bare_hash_when_only_one_type_applies(self):
        self.assert_cli_output(
            ("-H", "url", "--", UrlMD5Signal.get_examples()[0]),
            "url_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )

    def test_multiple_types_require_applicable_prefix_with_value(self):
        signal = VideoMD5Signal.get_examples()[0]
        for row in (signal, "video_md5", f"unknown {signal}", f"pdq {signal}"):
            with self.subTest(row=row):
                self.assert_cli_usage_error(
                    ("-H", "video", "--", row),
                    "expected '<signal_type> <signal_value>'.*--only-signal",
                )
        self.assert_cli_usage_error(
            ("-H", "video", "--", f"video_sha256 {signal}"),
            "is not a valid hash for video_sha256",
        )

    def test_mixed_types_from_stdin_match_each_row_in_order(self):
        sha256 = VideoSHA256Signal.get_examples()[0]
        md5, other_md5 = VideoMD5Signal.get_examples()[:2]
        rows = f"\nvideo_md5\t{md5}\nvideo_sha256 {sha256}  \nvideo_md5 {other_md5}\n"
        expected = [
            "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
            "video_sha256 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
            # The same bank and signal type again, for another row
            "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        ]
        with tempfile.TemporaryFile(mode="w+t") as stdin:
            stdin.write(rows)
            for args in ((), ("-A",)):
                stdin.seek(0)
                with patch("sys.stdin", stdin):
                    self.assert_cli_output(
                        ("-H", *args, "video", "-"), "\n".join(expected)
                    )

    def test_inferred_type_receives_whole_signal_value(self):
        self.cli_call("tx", "fetch")
        md5 = VideoMD5Signal.get_examples()[0]
        value = "synthetic  value with\ta tab"
        with patch.object(
            VideoMD5Signal, "validate_signal_str", return_value=md5
        ) as validate:
            self.assert_cli_output(
                ("-H", "video", "--", f"video_md5 {value}"),
                "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
            )
        # Then again for the matched record's signal, when converting it
        assert validate.call_args_list[0] == call(value)

    def test_trend_query_signal_is_rejected(self):
        self.cli_call("tx", "fetch")
        query = TrendQuerySignal.get_examples()[0]
        for args in (("trend_query", query), ("-S", "trend_query", query)):
            self.assert_cli_usage_error(args, "trend_query signals can't be matched")
        # Text is still matched against trend queries
        self.assert_cli_output(
            ("-S", "trend_query", "--", "bball now?"),
            "trend_query - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )

    def test_known_prefix_with_missing_index_is_skipped(self):
        self.cli_call("tx", "fetch")
        self.cli_call(
            "tx", "dataset", "rebuild-indices", "--clear", "-s", "video_sha256"
        )
        md5 = VideoMD5Signal.get_examples()[0]
        sha256 = VideoSHA256Signal.get_examples()[0]
        self.assert_cli_output(
            ("-H", "video", "--", f"video_sha256 {sha256}\nvideo_md5 {md5}"),
            "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )
        self.assert_cli_usage_error(
            ("-H", "video", "--", md5), "expected '<signal_type> <signal_value>'"
        )
        self.cli_call("tx", "dataset", "rebuild-indices", "--clear", "-s", "video_md5")
        self.assert_cli_output(("-H", "video", "--", f"video_md5 {md5}"), "")
        self.assert_cli_usage_error(
            ("-H", "video", "--", md5), "expected '<signal_type> <signal_value>'"
        )

    def test_invalid_row_does_not_print_earlier_matches_from_same_file(self):
        self.cli_call("tx", "fetch")
        md5 = VideoMD5Signal.get_examples()[0]
        with patch("threatexchange.cli.match_cmd.print", create=True) as output:
            self.assert_cli_usage_error(
                ("-H", "video", "--", f"video_md5 {md5}\nvideo_sha256 {md5}"),
                "is not a valid hash for video_sha256",
            )
        output.assert_not_called()

    def test_inference_does_not_accept_photo_preprocessing_shape(self):
        # Inferred prefixes start at column one; rotation labels are not type names.
        signal = VideoMD5Signal.get_examples()[0]
        for row in (f" video_md5 {signal}", f"ORIGINAL video_md5 {signal}"):
            with self.subTest(row=row):
                self.assert_cli_usage_error(
                    ("-H", "video", "--", row),
                    "expected '<signal_type> <signal_value>'",
                )

    def test_hashes_file_with_mixed_prefixes_and_whitespace(self):
        hash = VideoMD5Signal.get_examples()[0]
        with tempfile.TemporaryDirectory() as tmp_dir:
            hashes_file = pathlib.Path(tmp_dir) / "hashes.txt"
            hashes_file.write_text(
                f"  video_md5 {hash}  \n\n{hash}\nvideo_md5\t{hash}\n   \n"
            )
            # --all so that each of the three hashes is reported
            self.assert_cli_output(
                ("-H", "-A", "--only-signal", "video_md5", "video", str(hashes_file)),
                ["video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED"] * 3,
            )

    def test_hash_command_output_can_be_matched(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            # An empty file has a well known MD5 that is in the sample data
            content_file = pathlib.Path(tmp_dir) / "empty.bin"
            content_file.write_bytes(b"")
            # "tx" makes cli_call skip the default "match" subcommand
            hash_output = self.cli_call("tx", "hash", "video", str(content_file))
            assert hash_output.startswith("video_md5 ")
            assert "\nvideo_sha256 " in hash_output

            hashes_file = pathlib.Path(tmp_dir) / "hashes.txt"
            hashes_file.write_text(hash_output)
            self.assert_cli_output(
                ("-H", "video", str(hashes_file)),
                "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED\n"
                "video_sha256 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
            )

    def test_content_type_inferred_from_extension(self):
        with tempfile.NamedTemporaryFile(suffix=".mp4") as fp:
            self.assert_cli_output(
                (fp.name,),
                [
                    "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                    "video_sha256 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                ],
            )
        self.assert_cli_output(
            ("file", self.PHOTO), "pdq 16 (SAMPLE_SIGNALS) INVESTIGATION_SEED"
        )
        self.assert_cli_output(
            (self.PHOTO,), "pdq 16 (SAMPLE_SIGNALS) INVESTIGATION_SEED"
        )

    def test_content_type_inferred_from_contents(self):
        with open(self.PHOTO) as stdin, patch("sys.stdin", stdin):
            self.assert_cli_output(("-",), "pdq 16 (SAMPLE_SIGNALS) INVESTIGATION_SEED")
        self.assert_cli_output(
            ("--", RawTextSignal.get_examples()[0]),
            "raw_text 100% (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )
        with tempfile.NamedTemporaryFile(suffix=".bin") as fp:
            fp.write(bytes(range(256)))
            fp.flush()
            self.assert_cli_usage_error((fp.name,), "Can't tell what kind of content")

    def test_hash_output_piped_without_flags(self):
        hash_output = self.cli_call("tx", "hash", "photo", self.PHOTO)
        for args in ((), ("-",), ("-S", "pdq")):
            with self.subTest(args=args), tempfile.TemporaryFile("w+t") as stdin:
                stdin.write(hash_output)
                stdin.seek(0)
                with patch("sys.stdin", stdin):
                    self.assert_cli_output(
                        args, "pdq 16 (SAMPLE_SIGNALS) INVESTIGATION_SEED"
                    )

    def test_piped_file_names(self):
        for args in ((), ("photo",)):
            with (
                self.subTest(args=args),
                patch("sys.stdin", io.StringIO(f"{self.PHOTO}\n" * 2)),
            ):
                self.assert_cli_output(
                    args, ["pdq 16 (SAMPLE_SIGNALS) INVESTIGATION_SEED"] * 2
                )

    def test_only_signal_filters_piped_rows(self):
        md5, sha256 = (s.get_examples()[0] for s in (VideoMD5Signal, VideoSHA256Signal))
        rows = f"video_md5 {md5}\nvideo_sha256 {sha256}\n"
        with patch("sys.stdin", io.StringIO(rows)):
            self.assert_cli_output(
                ("-S", "video_md5"), "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED"
            )

    def test_no_input_on_terminal(self):
        with patch("sys.stdin.isatty", return_value=True):
            self.assert_cli_usage_error((), "Nothing to match")

    def test_signal_values_as_arguments(self):
        md5 = VideoMD5Signal.get_examples()[0]
        expected = "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED"
        self.assert_cli_output(("video_md5", md5), expected)
        self.assert_cli_output(("-S", "video_md5", md5), expected)
        self.assert_cli_output(("-S", "video_md5", "video_md5", md5), expected)
        # Text is not content for video_md5, so it must be its values
        self.assert_cli_output(("-S", "video_md5", "--", md5), expected)
        self.assert_cli_usage_error((md5,), "No such file.*-S pdq")
        self.assert_cli_usage_error(("video", md5), "No such file")
        self.assert_cli_usage_error(
            ("-S", "pdq", "video_md5", md5), "conflicts with video_md5"
        )
        self.assert_cli_usage_error(
            ("video_md5", "not an md5"), "is not a valid hash for video_md5"
        )

    def test_argument_too_long_for_a_file_name(self):
        # Before Python 3.14, checking for a file with this name raised OSError
        long_value = "a" * 300
        self.assert_cli_usage_error(
            ("video_md5", long_value), "is not a valid hash for video_md5"
        )
        self.assert_cli_usage_error((long_value,), "No such file")

    def test_type_name_wins_over_file_of_same_name(self):
        old_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp_dir:
            os.chdir(tmp_dir)
            try:
                pathlib.Path("video").write_bytes(b"")
                # "video" is read as the content type, so there is no input
                with patch("sys.stdin.isatty", return_value=True):
                    self.assert_cli_usage_error(("video",), "Nothing to match")
                self.assert_cli_output(
                    ("video", "./video"),
                    [
                        "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                        "video_sha256 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                    ],
                )
            finally:
                os.chdir(old_cwd)

    def test_url_content_is_the_url_not_its_download(self):
        url = URLSignal.get_examples()[0]
        expected = [
            "url - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
            "url_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        ]
        page = MagicMock(content=b"<html>Not a URL</html>")
        with patch("threatexchange.cli.helpers.requests.get", return_value=page) as get:
            self.assert_cli_output(("url", url), expected)
            # Also with the same content type and signal type name
            self.assert_cli_output(("-S", "url", "url", url), expected[:1])
            # A URL without a scheme isn't a file, but is still a URL
            self.assert_cli_output(("url", "example.invalid/no-match"), "")
            self.assert_cli_output(("url", "--", url), expected)
            get.assert_not_called()

        records = open_history_store(self._state_dir).list()
        record = next(r for r in records if r.content_ref == url)
        assert record.kind == "url"
        assert record.content_type_name == "url"
        assert record.signal_type_name_to_signal == {
            "url_md5": UrlMD5Signal.get_examples()[0]
        }

    def test_url_content_from_stdin(self):
        url = URLSignal.get_examples()[0]
        with tempfile.TemporaryFile(mode="w+t") as stdin:
            stdin.write(url)
            stdin.seek(0)
            with patch("sys.stdin", stdin):
                self.assert_cli_output(
                    ("url", "-"),
                    [
                        "url - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                        "url_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                    ],
                )

    def test_url_is_downloaded_for_other_content_types(self):
        # The page holds the sample text, so only a download can match it
        page = MagicMock(content=RawTextSignal.get_examples()[0].encode())
        with patch("threatexchange.cli.helpers.requests.get", return_value=page) as get:
            self.assert_cli_output(
                ("text", "https://example.invalid/page.txt"),
                "raw_text 100% (SAMPLE_SIGNALS) INVESTIGATION_SEED",
            )
            get.assert_called_once()

    def test_url_hashes_are_still_signal_values(self):
        self.assert_cli_output(
            ("-H", "url", "--", UrlMD5Signal.get_examples()[0]),
            "url_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )
        self.assert_cli_usage_error(
            ("-H", "url", "--", URLSignal.get_examples()[0]),
            "is not a valid hash for url_md5",
        )

    def test_non_photo_match_with_rotations(self):
        with tempfile.NamedTemporaryFile() as f:
            for content_type, value in [
                ("url", "example.com"),
                ("text", f.name),
                ("video", f.name),
            ]:
                self.assert_cli_usage_error(
                    ("--rotations", content_type, value),
                    msg_regex="--rotations flag is only available for Photo content type",
                )

    def test_photo_hash_with_rotations(self):
        test_file = pathlib.Path(
            __file__ + "../../../../../../pdq/data/bridge-mods/aaa-orig.jpg"
        ).resolve()

        rotated_images = PhotoContent.all_simple_rotations(test_file.read_bytes())

        for rotation, image in rotated_images.items():
            with tempfile.NamedTemporaryFile() as tmp_file:
                tmp_file.write(image)

                if rotation == RotationType.ROTATE270:
                    rotation = RotationType.ROTATE90
                elif rotation == RotationType.ROTATE90:
                    rotation = RotationType.ROTATE270

                self.assert_cli_output(
                    ("--rotations", "photo", tmp_file.name),
                    f"pdq {rotation.name} 16 (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                )

    def test_photo_match_low_quality(self):
        # A solid image is below the PDQ quality threshold, so it has no hash
        with tempfile.NamedTemporaryFile(suffix=".bmp") as tmp_file:
            Image.new("RGB", (100, 100)).save(tmp_file.name)
            for args in [
                ("photo", tmp_file.name),
                ("--rotations", "photo", tmp_file.name),
            ]:
                self.assert_cli_output(args, "")


_EMPTY_VIDEO_MATCHES = [
    "video_md5 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
    "video_sha256 - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
]
_UNKNOWN_ID = "m00000000-0000-4000-8000-000000000000"


@pytest.mark.parametrize(
    ("arg", "expected"),
    [
        (
            "m244083ed-f3e3-4468-8104-cc0b9add7f36",
            "244083ed-f3e3-4468-8104-cc0b9add7f36",
        ),
        (
            "m244083ED-F3E3-4468-8104-CC0B9ADD7F36",
            "244083ed-f3e3-4468-8104-cc0b9add7f36",
        ),
        # The m prefix is required
        ("244083ed-f3e3-4468-8104-cc0b9add7f36", None),
        ("M244083ed-f3e3-4468-8104-cc0b9add7f36", None),
        # Only the canonical hyphenated form
        ("m244083edf3e344688104cc0b9add7f36", None),
        ("m{244083ed-f3e3-4468-8104-cc0b9add7f36}", None),
        ("m244083ed-f3e3-4468-8104-cc0b9add7f36 ", None),
        ("m244083ed-f3e3-4468-8104-cc0b9add7f3", None),
        ("mfoo", None),
        ("m", None),
    ],
)
def test_parse_match_history_id(arg: str, expected: t.Optional[str]) -> None:
    assert parse_match_history_id(arg) == expected


class MatchHistoryInputTest(ThreatExchangeCLIE2eTest):
    COMMON_CALL_ARGS = ("match",)

    def history(self) -> SqliteHistoryStore:
        return open_history_store(self._state_dir)

    def add_record(self, signals: t.Dict[str, str]) -> str:
        return "m" + self.history().append(
            SignalQueryHistoryRecord("file", "/some/file", signals)
        )

    def match_empty_video_file(self) -> str:
        with tempfile.NamedTemporaryFile() as fp:
            self.assert_cli_output(("video", fp.name), _EMPTY_VIDEO_MATCHES)
        (record,) = self.history().list()
        return f"m{record.id}"

    def test_match_history_id_replays_signals(self):
        match_id = self.match_empty_video_file()
        self.assert_cli_output(("video", match_id), _EMPTY_VIDEO_MATCHES)
        # A replay is not recorded again
        assert len(self.history().list()) == 1

    def test_match_history_id_any_case(self):
        match_id = self.match_empty_video_file()
        self.assert_cli_output(
            ("video", "m" + match_id[1:].upper()), _EMPTY_VIDEO_MATCHES
        )

    def test_unknown_match_history_id(self):
        self.assert_cli_usage_error(
            ("video", _UNKNOWN_ID), f"No such match history id {_UNKNOWN_ID}"
        )

    def test_unknown_id_fails_before_matching_other_inputs(self):
        with (
            tempfile.NamedTemporaryFile() as fp,
            patch.object(VideoMD5Signal, "hash_from_file") as hash_from_file,
        ):
            self.assert_cli_usage_error(("video", fp.name, _UNKNOWN_ID))
        hash_from_file.assert_not_called()

    def test_match_history_id_wins_over_file(self):
        match_id = self.match_empty_video_file()
        with tempfile.TemporaryDirectory() as tmp:
            # This file would not match anything
            (pathlib.Path(tmp) / _UNKNOWN_ID).write_text("not empty")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assert_cli_usage_error(("video", _UNKNOWN_ID), "No such match")
                (pathlib.Path(tmp) / match_id).write_text("not empty")
                self.assert_cli_output(("video", match_id), _EMPTY_VIDEO_MATCHES)
            finally:
                os.chdir(cwd)

    def test_without_prefix_is_a_file(self):
        self.assert_cli_usage_error(
            ("video", _UNKNOWN_ID[1:]), f"No such file '{_UNKNOWN_ID[1:]}'"
        )

    def test_mixed_files_and_ids(self):
        match_id = self.match_empty_video_file()
        with tempfile.NamedTemporaryFile() as fp:
            self.assert_cli_output(
                ("video", match_id, fp.name, match_id), _EMPTY_VIDEO_MATCHES * 3
            )
        # Only the file is recorded
        assert len(self.history().list()) == 2

    def test_without_content_type(self):
        match_id = self.match_empty_video_file()
        self.assert_cli_output((match_id,), _EMPTY_VIDEO_MATCHES)

    def test_leading_signal_type_limits_signals(self):
        match_id = self.match_empty_video_file()
        self.assert_cli_output(("video_md5", match_id), _EMPTY_VIDEO_MATCHES[0])

    def test_only_signal(self):
        match_id = self.match_empty_video_file()
        self.assert_cli_output(
            ("-S", "video_md5", "video", match_id), _EMPTY_VIDEO_MATCHES[0]
        )

    def test_signals_that_dont_apply_are_skipped(self):
        match_id = self.add_record(
            {
                UrlMD5Signal.get_name(): UrlMD5Signal.get_examples()[0],
                VideoMD5Signal.get_name(): VideoMD5Signal.get_examples()[0],
            }
        )
        self.assert_cli_output(("video", match_id), _EMPTY_VIDEO_MATCHES[0])
        self.assert_cli_output(("text", match_id), "")

    def test_empty_record(self):
        self.assert_cli_output(("video", self.add_record({})), "")

    def test_invalid_recorded_signal(self):
        match_id = self.add_record({VideoMD5Signal.get_name(): "not an md5"})
        self.assert_cli_usage_error(
            ("video", match_id),
            f"'not an md5' from {match_id} is not a valid hash for video_md5",
        )

    def test_rotations_rejected(self):
        self.assert_cli_usage_error(
            ("--rotations", "photo", self.add_record({})),
            "--rotations can't be used",
        )

    def test_other_commands_dont_accept_ids(self):
        self.assert_cli_usage_error(
            ("tx", "hash", "video", _UNKNOWN_ID), f"(?i)no such file {_UNKNOWN_ID}"
        )
