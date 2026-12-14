# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import tempfile
import os
from unittest.mock import patch
from PIL import Image
from threatexchange.cli.history_store import FileHistoryStore
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    ThreatExchangeCLIE2eTest,
)
from threatexchange.content_type.content_base import RotationType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.url_md5 import UrlMD5Signal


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
                    "video_md5 - (Sample Signals) INVESTIGATION_SEED",
                    "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
                ],
            )

            (record,) = FileHistoryStore(self._state_dir / "history.json", None).list()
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
            "video_md5 - (Sample Signals) INVESTIGATION_SEED",
        )
        assert not (self._state_dir / "history.json").exists()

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
            "video_md5 - (Sample Signals) INVESTIGATION_SEED",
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
            "url_md5 - (Sample Signals) INVESTIGATION_SEED",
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

    def test_mixed_types_from_stdin_keep_order_and_dedup_per_type(self):
        sha256 = VideoSHA256Signal.get_examples()[0]
        md5, other_md5 = VideoMD5Signal.get_examples()[:2]
        rows = f"\nvideo_md5\t{md5}\nvideo_sha256 {sha256}  \nvideo_md5 {other_md5}\n"
        expected = [
            "video_md5 - (Sample Signals) INVESTIGATION_SEED",
            "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
        ]
        with tempfile.TemporaryFile(mode="w+t") as stdin:
            stdin.write(rows)
            for args, matches in (((), expected), (("-A",), expected + expected[:1])):
                stdin.seek(0)
                with patch("sys.stdin", stdin):
                    self.assert_cli_output(
                        ("-H", *args, "video", "-"), "\n".join(matches)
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
                "video_md5 - (Sample Signals) INVESTIGATION_SEED",
            )
        validate.assert_called_once_with(value)

    def test_known_prefix_with_missing_index_is_skipped(self):
        self.cli_call("tx", "fetch")
        self.cli_call(
            "tx", "dataset", "rebuild-indices", "--clear", "-s", "video_sha256"
        )
        md5 = VideoMD5Signal.get_examples()[0]
        self.assert_cli_output(
            ("-H", "video", "--", f"video_sha256 not-used\nvideo_md5 {md5}"),
            "video_md5 - (Sample Signals) INVESTIGATION_SEED",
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
                ["video_md5 - (Sample Signals) INVESTIGATION_SEED"] * 3,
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
                "video_md5 - (Sample Signals) INVESTIGATION_SEED\n"
                "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
            )

    def test_content_type_inferred_from_extension(self):
        with tempfile.NamedTemporaryFile(suffix=".mp4") as fp:
            self.assert_cli_output(
                (fp.name,),
                [
                    "video_md5 - (Sample Signals) INVESTIGATION_SEED",
                    "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
                ],
            )
        self.assert_cli_output(
            ("file", self.PHOTO), "pdq 16 (Sample Signals) INVESTIGATION_SEED"
        )
        self.assert_cli_output(
            (self.PHOTO,), "pdq 16 (Sample Signals) INVESTIGATION_SEED"
        )

    def test_content_type_inferred_from_contents(self):
        with open(self.PHOTO) as stdin, patch("sys.stdin", stdin):
            self.assert_cli_output(("-",), "pdq 16 (Sample Signals) INVESTIGATION_SEED")
        self.assert_cli_output(
            ("--", RawTextSignal.get_examples()[0]),
            "raw_text 100% (Sample Signals) INVESTIGATION_SEED",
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
                        args, "pdq 16 (Sample Signals) INVESTIGATION_SEED"
                    )

    def test_no_input_on_terminal(self):
        with patch("sys.stdin.isatty", return_value=True):
            self.assert_cli_usage_error((), "Nothing to match")

    def test_signal_values_as_arguments(self):
        md5 = VideoMD5Signal.get_examples()[0]
        expected = "video_md5 - (Sample Signals) INVESTIGATION_SEED"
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
                        "video_md5 - (Sample Signals) INVESTIGATION_SEED",
                        "video_sha256 - (Sample Signals) INVESTIGATION_SEED",
                    ],
                )
            finally:
                os.chdir(old_cwd)

    def test_non_photo_match_with_rotations(self):
        with tempfile.NamedTemporaryFile() as f:
            for content_type in ["url", "text", "video"]:
                self.assert_cli_usage_error(
                    ("--rotations", content_type, f.name),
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
                    f"pdq {rotation.name} 16 (Sample Signals) INVESTIGATION_SEED",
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
