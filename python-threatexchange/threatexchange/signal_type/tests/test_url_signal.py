# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

import pytest

from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.url import URLSignal


@pytest.mark.parametrize(
    "text",
    [
        "HTTPS://EXAMPLE.invalid:443/A%2Fb?z=1&a=2#Fragment",
        "\t\u2003https://example.invalid/path\n",
        "example.invalid/path",
        "not a URL",
    ],
)
def test_url_signal_round_trip_preserves_legacy_output(text: str) -> None:
    expected = SignalType.validate_signal_str(text)
    value = URLSignal.fromStr(text)
    assert str(value) == URLSignal.validate_signal_str(text) == expected
    assert str(URLSignal.fromStr(str(value))) == expected


def test_url_signal_preserves_legacy_empty_input_behavior() -> None:
    # Whitespace-only input still produces an empty value, which is valid for
    # the constructor but remains rejected at both raw-string entry points.
    whitespace = " \t\n"
    value = URLSignal.fromStr(whitespace)
    assert str(value) == URLSignal.validate_signal_str(whitespace) == ""
    assert str(URLSignal(str(value))) == ""
    with pytest.raises(ValueError, match="empty hash"):
        URLSignal.fromStr(str(value))
    with pytest.raises(ValueError, match="empty hash"):
        URLSignal.validate_signal_str(str(value))


def test_url_signal_constructor_stores_trimmed_value_without_copying() -> None:
    original = "https://example.invalid/path"
    assert str(URLSignal(original)) is original
    with pytest.raises(ValueError, match="already be trimmed"):
        URLSignal(f"\u2003{original}")
    with pytest.raises(ValueError, match="already be trimmed"):
        URLSignal(f"{original}\t")


def test_url_signal_parity_with_str_subclass() -> None:
    class Key(str):
        def strip(self, chars: str | None = None, /) -> str:
            return Key(super().strip(chars))

        def __getitem__(self, key: t.SupportsIndex | slice, /) -> str:
            raise TypeError("custom indexing")

        def __str__(self) -> str:
            return "display text, not the underlying key"

    expected = "https://example.invalid/path"
    raw = Key(f" \t{expected}\n")
    assert URLSignal.validate_signal_str(raw) == str(URLSignal.fromStr(raw)) == expected
    assert str(URLSignal(Key(expected))) == expected


def test_url_signal_value_cannot_be_changed_or_deleted() -> None:
    original = "https://example.invalid/original"
    replacement = "https://example.invalid/replacement"
    value = URLSignal(original)

    with pytest.raises(AttributeError, match="read-only"):
        setattr(value, "_value", replacement)
    with pytest.raises(AttributeError, match="read-only"):
        delattr(value, "_value")
    with pytest.raises(AttributeError, match="read-only"):
        URLSignal.__init__(value, replacement)

    assert str(value) == original


def test_url_signal_requires_text() -> None:
    not_text = t.cast(str, b"https://example.invalid/")
    for constructor in (URLSignal, URLSignal.fromStr, URLSignal.validate_signal_str):
        with pytest.raises(TypeError, match="URL signal must be a string"):
            constructor(not_text)


def test_url_signal_exact_match_query_parity() -> None:
    original = "HTTPS://example.invalid:443/A%2Fb?z=1&a=2#Fragment"
    different = "https://example.invalid/A%2Fb?z=1&a=2#Fragment"
    signal_index = URLSignal.get_index_cls().build(
        [(original, "first"), (original, "second"), (different, "third")]
    )

    for query, expected in (
        (f" {original}\n", ["first", "second"]),
        (different, ["third"]),
        (original.replace("%2F", "/"), []),
    ):
        legacy = SignalType.validate_signal_str(query)
        value = URLSignal.fromStr(query)
        assert [m.metadata for m in signal_index.query(legacy)] == expected
        assert [m.metadata for m in signal_index.query(str(value))] == expected
        assert URLSignal.matches_str(str(value), original).match == (legacy == original)
