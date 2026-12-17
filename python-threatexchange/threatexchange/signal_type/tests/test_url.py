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
            (URL, "http://github.com/facebook/ThreatExchange", False),
        ]


@pytest.mark.parametrize("url", ["", " ", f" {URL}", f"{URL}\n"])
def test_constructor_requires_stripped_nonempty(url: str) -> None:
    with pytest.raises(ValueError):
        URLSignal(url)
