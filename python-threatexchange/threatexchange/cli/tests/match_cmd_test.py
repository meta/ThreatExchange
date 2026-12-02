# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import tempfile
import os
from PIL import Image
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    ThreatExchangeCLIE2eTest,
)
from threatexchange.content_type.content_base import RotationType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.signal_type.md5 import VideoMD5Signal


class MatchCommandTest(ThreatExchangeCLIE2eTest):
    COMMON_CALL_ARGS = ("match",)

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

    def test_hash(self):
        hash = VideoMD5Signal.get_examples()[0]
        self.assert_cli_output(
            ("-H", "--only-signal", "video_md5", "video", "--", hash),
            "video_md5 - (Sample Signals) INVESTIGATION_SEED",
        )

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

    def test_hash_prefix_requires_only_signal(self):
        # Without --only-signal the prefix is not interpreted, and video
        # still has more than one signal type, so we ask for --only-signal
        hash = VideoMD5Signal.get_examples()[0]
        self.assert_cli_usage_error(
            ("-H", "video", "--", f"video_md5 {hash}"),
            "supports more than one SignalType",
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
            hash_output = self.cli_call(
                "tx", "hash", "--signal-type", "video_md5", "video", str(content_file)
            )
            assert hash_output.startswith("video_md5 ")

            hashes_file = pathlib.Path(tmp_dir) / "hashes.txt"
            hashes_file.write_text(hash_output)
            self.assert_cli_output(
                ("-H", "--only-signal", "video_md5", "video", str(hashes_file)),
                "video_md5 - (Sample Signals) INVESTIGATION_SEED",
            )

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
