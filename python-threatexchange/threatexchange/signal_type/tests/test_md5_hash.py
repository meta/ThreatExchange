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
    "text", ["008aBcDe" * 4, "\u2003\n\t" + "008ABCDE" * 4 + "\r\xa0"]
)
def test_video_md5_normalizes_and_round_trips(text: str) -> None:
    canonical = "008abcde" * 4
    value = VideoMD5Signal.fromStr(text)

    assert str(value) == VideoMD5Signal.validate_signal_str(text) == canonical
    assert str(VideoMD5Signal.fromStr(str(value))) == canonical
    assert str(value) is str(value)  # Reuse the index key, not just its contents.
    assert not hasattr(value, "__dict__")


def test_video_md5_constructor_reuses_normalized_key() -> None:
    canonical = "008abcde" * 4
    assert str(VideoMD5Signal(canonical)) is canonical
    with pytest.raises(ValueError, match="not a valid MD5 hash"):
        VideoMD5Signal(canonical.upper())


def test_video_md5_preserves_legacy_str_subclass_behavior() -> None:
    class PreservesTrailingNewline(str):
        def strip(self, chars: str | None = None, /) -> str:
            return self[:]

    # The legacy regex's $ anchor matches before one final newline.
    canonical = "a" * 32 + "\n"
    text = PreservesTrailingNewline(canonical.upper())
    parsed = str(VideoMD5Signal.fromStr(text))
    assert parsed == VideoMD5Signal.validate_signal_str(text) == canonical


@pytest.mark.parametrize(
    "text",
    ["", "a" * 31, "a" * 33, "g" * 32, "０" + "0" * 31, "ab " + "cd" * 15],
)
def test_video_md5_rejects_malformed_text(text: str) -> None:
    message = "not a valid MD5 hash"
    with pytest.raises(ValueError, match=message):
        VideoMD5Signal.fromStr(text)
    with pytest.raises(ValueError, match=message):
        VideoMD5Signal.validate_signal_str(text)


def test_video_md5_value_queries_existing_index() -> None:
    canonical = "008abcde" * 4
    miss = "0" * 32
    index = VideoMD5Signal.get_index_cls().build(
        [(canonical, "first"), (canonical, "second")]
    )

    for text, expected in [
        (" \t" + canonical.upper() + "\n", [("first", "-"), ("second", "-")]),
        (miss, []),
    ]:
        value = VideoMD5Signal.fromStr(text)
        legacy_key = text.strip().lower()
        for key in (legacy_key, str(value)):
            assert [
                (match.metadata, match.similarity_info.pretty_str())
                for match in index.query(key)
            ] == expected
