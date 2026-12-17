# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import pytest
from threatexchange.signal_type.md5 import VideoMD5Signal

TEST_FILE = pathlib.Path(__file__).parent.parent.parent.parent.joinpath(
    "data", "sample-b.jpg"
)


def test_can_hash_simple_files():
    """
    Test that the VideoMD5Signal produces the expected hash.
    """
    with open(TEST_FILE, "rb") as f:
        file_content = f.read()

    expected_hash = "d35c785545392755e7e4164457657269"
    computed_hash = VideoMD5Signal.hash_from_bytes(file_content)
    assert computed_hash == expected_hash, "MD5 hash does not match"


@pytest.mark.parametrize(
    "text",
    ["", "a" * 31, "a" * 33, "g" * 32, "0 0" + "aa" * 15, "aa" * 15, "aa" * 17],
)
def test_fromstr_rejects_invalid_hex_or_length(text: str) -> None:
    with pytest.raises(ValueError):
        VideoMD5Signal.fromStr(text)


def test_fromstr_roundtrip() -> None:
    for example in VideoMD5Signal.get_examples():
        signal = VideoMD5Signal.fromStr(example)
        assert str(signal) == example
        assert signal == VideoMD5Signal(bytes.fromhex(example))
    upper = VideoMD5Signal.get_examples()[0].upper()
    assert str(VideoMD5Signal.fromStr(f" {upper} ")) == upper.lower()
    assert VideoMD5Signal.validate_signal_str(upper) == upper.lower()
