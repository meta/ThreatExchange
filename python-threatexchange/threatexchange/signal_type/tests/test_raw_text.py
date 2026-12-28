# Copyright (c) Meta Platforms, Inc. and affiliates.

from threatexchange.signal_type.index import IndexMatch
from threatexchange.signal_type.raw_text import LevenshteinLinearSearch, RawTextSignal
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashValidateCase,
    TMatchesStrCase,
)
import typing as t

import pytest


class TestRawTextSignal(SignalTypeAutoTest):
    TYPE = RawTextSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        return [
            ("a", "a"),  # Normal case
            ("a ", "a"),  # Whitespace is trimmed
            ("", ValueError),
            (" \t\n", ValueError),  # Only whitespace
            ("  Mixed Case,  inner  spaces ", "Mixed Case,  inner  spaces"),
        ]

    def get_matches_str_cases(self) -> t.Iterable[TMatchesStrCase]:
        return [
            ("", "", True, 0),  # Empty strings match
            ("a", "a", True, 0),  # Identical single-character match
            ("a", "b", False, 1),  # Single-character mismatch
            ("abcdefghij", "a", False, 9),  # Longer string doesn't match shorter
            ("a", "abcdefghi", False, 8),  # Shorter string doesn't match longer
            ("a a a a a a a a a", "aaaaaaaaa", True, 0),  # Normalization removes spaces
            ("sooooooo cool", "so o cool", True, 0),  # Repeats are collapsed
            ("ab" * 9 + "a", "ab" * 9 + "c", False, 1),  # Fails threshold 95%
            ("ab" * 10, "ab" * 9 + "ac", True, 1),  # Meets threshold with 20 chars
            # Case is ignored, and a small edit still matches
            (
                "The quick brown fox jumps over the lazy dog",
                "the QUICK brown fox jumps over the lazy dogs",
            ),
            ("привет мир как дела", "привет мир как дела"),
            ("東京タワーに行きます", "東京タワーに行きます"),
            ("привет мир как дела", "пока", False),
        ]

    def test_index_loads_old_pickle_state(self) -> None:
        idx = LevenshteinLinearSearch.__new__(LevenshteinLinearSearch)
        idx.__setstate__({"state": [("Hello World", 1)]})
        assert vars(idx) == {"normalized_state": [("helloworld", 1)]}
        matches: t.List[IndexMatch[int]] = idx.query("hello world")
        assert [m.metadata for m in matches] == [1]


@pytest.mark.parametrize("text", ["", " ", " a", "a\n"])
def test_constructor_requires_stripped_nonempty(text: str) -> None:
    with pytest.raises(ValueError):
        RawTextSignal(text)
