# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

import pytest

from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashValidateCase,
    TMatchesStrCase,
)
from threatexchange.signal_type.url import URLSignal

URL = "https://github.com/facebook/ThreatExchange"


class TestURLSignal(SignalTypeAutoTest):
    TYPE = URLSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        return [
            URL,
            (f" {URL}\n", URL),
            ("", ValueError),
            (" \t\n", ValueError),  # Only whitespace
        ]

    def get_matches_str_cases(self) -> t.Iterable[TMatchesStrCase]:
        return [
            (URL, URL),
            (URL, URL + "/issues", False),
            (URL, "http://github.com/facebook/ThreatExchange"),
            (URL, "www.github.com/facebook/ThreatExchange/"),
            (URL, URL.lower(), False),  # Paths can be case sensitive
            ("mailto:a@github.com", "github.com", False),
        ]


@pytest.mark.parametrize("url", ["", " ", f" {URL}", f"{URL}\n"])
def test_constructor_requires_stripped_nonempty(url: str) -> None:
    with pytest.raises(ValueError):
        URLSignal(url)


def test_index_normalizes() -> None:
    index = URLSignal.get_index_cls().build(
        [("https://google.com", 1), ("www.google.com", 2), ("not a url", 3)]
    )

    def query(url: str) -> t.List[int]:
        return [m.metadata for m in index.query(url)]

    for url in ("google.com", "www.google.com", "http://google.com/"):
        assert query(url) == [1, 2]
    assert query("google.com/a") == []
    assert query("mailto:a@google.com") == []
    # Exchanges can have signals that aren't valid URLs
    assert query("not a url") == [3]
