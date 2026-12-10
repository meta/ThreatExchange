# Copyright (c) Meta Platforms, Inc. and affiliates.

import pytest
from threatexchange.signal_type.url_md5 import UrlMD5Signal

URL_TEST = "www.facebook.com/?user=123"
FULL_URL_TEST = "https://www.facebook.com/?user=123"
URL_TEST_MD5 = "e359430911fe80c2dd526d3cca21da30"


def test_can_hash_simple_url():
    assert (
        UrlMD5Signal.hash_from_str(URL_TEST) == URL_TEST_MD5
    ), "MD5 hash does not match"


def test_can_hash_full_url():
    assert (
        UrlMD5Signal.hash_from_str(FULL_URL_TEST) == URL_TEST_MD5
    ), "MD5 hash does not match"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("00" + "ab" * 15, "00" + "ab" * 15),
        ("\t00" + "AB" * 15 + "\n", "00" + "AB" * 15),
        ("00" + "aB" * 15, "00" + "aB" * 15),
        ("ab" * 7 + "  " + "cd" * 8, "ab" * 7 + "  " + "cd" * 8),
        ("g" * 32, "g" * 32),
        ("\u2003legacy key \u00e9\u2003", "legacy key \u00e9"),
        (" \t\n", ""),
    ],
)
def test_url_md5_preserves_legacy_text(value: str, expected: str) -> None:
    validated = UrlMD5Signal.validate_signal_str(value)
    assert validated == expected
    assert str(UrlMD5Signal.fromStr(value)) == validated
    if expected:
        assert str(UrlMD5Signal.fromStr(expected)) == expected


def test_url_md5_packs_canonical_digest() -> None:
    digest = "00" + "ab" * 15
    packed = b"\x00" + b"\xab" * 15
    value = UrlMD5Signal.fromStr("\u2003" + digest + "\n")
    assert value._payload == packed
    assert str(value) == digest
    assert str(UrlMD5Signal(packed)) == digest


def test_url_md5_rejects_wrong_packed_width() -> None:
    with pytest.raises(ValueError, match="must be 16 bytes"):
        UrlMD5Signal(b"\x00" * 15)


def test_url_md5_accepts_packed_bytes_subclass() -> None:
    class PackedDigest(bytes):
        def __getattribute__(self, name: str) -> object:
            if name == "__class__":
                return str
            return super().__getattribute__(name)

    signal = UrlMD5Signal(PackedDigest(b"\xab" * 16))
    assert type(signal._payload) is bytes
    assert str(signal) == "ab" * 16
    with pytest.raises(ValueError, match="must be 16 bytes"):
        UrlMD5Signal(PackedDigest(b"\x00" * 15))


def test_url_md5_preserves_str_subclass_output() -> None:
    class LegacyText(str):
        def strip(self, chars: str | None = None, /) -> str:
            return self

        def __getattribute__(self, name: str) -> object:
            if name == "__class__":
                return bytes
            return super().__getattribute__(name)

    text = LegacyText("ab" * 16)
    assert str(UrlMD5Signal.fromStr(text)) is text
    assert UrlMD5Signal.validate_signal_str(text) is text


def test_url_md5_rejects_empty_input() -> None:
    with pytest.raises(ValueError, match="empty hash"):
        UrlMD5Signal.fromStr("")
    with pytest.raises(ValueError, match="empty hash"):
        UrlMD5Signal.validate_signal_str("")


def test_url_md5_index_preserves_exact_keys() -> None:
    lower = "00" + "ab" * 15
    upper = lower.upper()
    idx = UrlMD5Signal.get_index_cls().build(
        [(lower, "first"), (upper, "uppercase"), (lower, "second"), ("", "blank")]
    )
    queries = [
        (f" {lower}\n", ["first", "second"]),
        (upper, ["uppercase"]),
        (" \t", ["blank"]),
        ("00" + "Ab" * 15, []),
    ]
    for text, expected in queries:
        key = str(UrlMD5Signal.fromStr(text))
        assert key == UrlMD5Signal.validate_signal_str(text)
        assert [m.metadata for m in idx.query(key)] == expected
