# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import pytest
from threatexchange.signal_type.sha256 import VideoSHA256Signal

TEST_FILE = pathlib.Path(__file__).parent.parent.parent.parent.joinpath(
    "data", "sample-b.jpg"
)


def test_can_hash_simple_files():
    """
    Test that the VideoSHA256Signal produces the expected hash.
    """
    with open(TEST_FILE, "rb") as f:
        file_content = f.read()

    expected_hash = "b5b0799616df52d475a3968dc7e54f1d0724c912244ffa6175bc786375dd7298"
    computed_hash = VideoSHA256Signal.hash_from_bytes(file_content)
    assert computed_hash == expected_hash, "SHA256 hash does not match"


_SYNTHETIC_SHA256 = "00" + "aB12" * 15 + "Fa"


@pytest.mark.parametrize(
    "signal_str",
    [
        _SYNTHETIC_SHA256.lower(),
        _SYNTHETIC_SHA256.upper(),
        f" \t{_SYNTHETIC_SHA256}\r\n",
        f"\u00a0\u2003{_SYNTHETIC_SHA256}\u3000",
    ],
)
def test_validated_sha256_round_trips(signal_str: str) -> None:
    expected = _SYNTHETIC_SHA256.lower()
    signal = VideoSHA256Signal.fromStr(signal_str)

    assert str(signal) == VideoSHA256Signal.validate_signal_str(signal_str) == expected
    assert str(VideoSHA256Signal.fromStr(str(signal))) == expected


@pytest.mark.parametrize(
    "signal_str",
    [
        "",
        " \t\n",
        " \tBAD\n",
        "a" * 63,
        "a" * 65,
        "a" * 63 + "g",
        "a" * 63 + "\uff10",
        "0x" + "a" * 62,
        "a" * 32 + " " + "a" * 32,
    ],
)
def test_rejects_invalid_sha256(signal_str: str) -> None:
    expected = f"{signal_str!r} is not a valid SHA256 hash"
    with pytest.raises(ValueError) as parser_error:
        VideoSHA256Signal.fromStr(signal_str)
    with pytest.raises(ValueError) as validator_error:
        VideoSHA256Signal.validate_signal_str(signal_str)
    assert str(parser_error.value) == str(validator_error.value) == expected


def test_constructor_stores_canonical_sha256_key() -> None:
    key = _SYNTHETIC_SHA256.lower()
    assert str(VideoSHA256Signal(key)) is key
    with pytest.raises(ValueError):
        VideoSHA256Signal(f"{key}\n")
    with pytest.raises(ValueError):
        VideoSHA256Signal(key.upper())


def test_validated_sha256_queries_existing_index() -> None:
    key = _SYNTHETIC_SHA256.lower()
    index = VideoSHA256Signal.get_index_cls().build([(key, "first"), (key, "second")])
    signal = VideoSHA256Signal.fromStr(f"\n{_SYNTHETIC_SHA256.upper()} ")

    matches = index.query(str(signal))

    assert [match.metadata for match in matches] == ["first", "second"]
    assert [match.similarity_info.pretty_str() for match in matches] == ["-", "-"]
    assert index.query(str(VideoSHA256Signal("0" * 64))) == []
