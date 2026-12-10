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
    value = URLSignal(text)
    assert str(value) == expected
    assert str(URLSignal(str(value))) == expected
    assert URLSignal.validate_signal_str(text) == expected


def test_url_signal_preserves_legacy_empty_input_behavior() -> None:
    # The legacy validator checks emptiness before trimming, so its empty output
    # for whitespace-only input cannot be passed back into the constructor.
    whitespace = " \t\n"
    value = URLSignal(whitespace)
    assert str(value) == URLSignal.validate_signal_str(whitespace) == ""
    with pytest.raises(ValueError, match="empty hash"):
        URLSignal(str(value))
    with pytest.raises(ValueError, match="empty hash"):
        URLSignal.validate_signal_str(str(value))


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
    with pytest.raises(TypeError, match="URL signal must be a string"):
        URLSignal(t.cast(str, b"https://example.invalid/"))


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
        value = URLSignal(query)
        assert [m.metadata for m in signal_index.query(legacy)] == expected
        assert [m.metadata for m in signal_index.query(str(value))] == expected
        assert URLSignal.matches_str(str(value), original).match == (legacy == original)
