# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle

import pytest
from threatexchange.signal_type.index import IndexMatch
from threatexchange.signal_type.raw_text import LevenshteinLinearSearch, RawTextSignal
from threatexchange.signal_type.tests.signal_type_test_helper import (
    MatchesStrAutoTest,
    THashValidateCase,
    TMatchesStrCase,
)
import typing as t


class TestRawTextSignal(MatchesStrAutoTest):
    TYPE = RawTextSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        return [
            ("a", "a"),  # Normal case
            ("a ", "a"),  # Whitespace is trimmed
            ("", ValueError),
        ]

    @pytest.mark.skip(
        reason="RawTextSignal is not a FileHasher, compare_hash is not supported"
    )
    def test_compare_hash(self) -> None:
        pass

    def get_matches_str_cases(self) -> t.Iterable[TMatchesStrCase]:
        return [
            ("", "", True, 0),  # Empty strings match
            ("a", "a", True, 0),  # Identical single-character match
            ("a", "b", False, 1),  # Single-character mismatch
            ("aaaaaaaaaa", "a", False, 9),  # Longer string doesn't match shorter
            ("a", "aaaaaaaaa", False, 8),  # Shorter string doesn't match longer
            ("a a a a a a a a a", "aaaaaaaaa", True, 0),  # Normalization removes spaces
            ("a" * 19, "a" * 18 + "b", False, 1),  # Fails threshold 95%
            ("a" * 20, "a" * 19 + "b", True, 1),  # Meets threshold with 20 chars
        ]

    @pytest.mark.parametrize(
        "a, b, expected",
        [
            ("привет мир как дела", "привет мир как дела", True),
            ("東京タワーに行きます", "東京タワーに行きます", True),
            ("привет мир как дела", "пока", False),
        ],
    )
    def test_matches_str_non_ascii(self, a: str, b: str, expected: bool) -> None:
        assert self.TYPE.matches_str(a, b).match == expected

    def test_index_matches_matches_str(self) -> None:
        signals = [
            "The quick brown fox jumps over the lazy dog",
            "The quick brown fox jumps over the lazy cat",
            "привет мир как дела у тебя сегодня",
            "a" * 20,
            "",
        ]
        queries = signals + [
            "the QUICK brown fox jumps over the lazy dogs",
            "a" * 19 + "b",
            "something else entirely",
        ]
        idx = LevenshteinLinearSearch.build((s, i) for i, s in enumerate(signals))
        idx = pickle.loads(pickle.dumps(idx))
        for q in queries:
            expected = {
                i for i, s in enumerate(signals) if self.TYPE.matches_str(s, q).match
            }
            assert {m.metadata for m in idx.query(q)} == expected, q

    def test_index_loads_old_pickle_state(self) -> None:
        idx = LevenshteinLinearSearch.__new__(LevenshteinLinearSearch)
        idx.__setstate__({"state": [("Hello World", 1)]})
        assert vars(idx) == {"normalized_state": [("helloworld", 1)]}
        matches: t.List[IndexMatch[int]] = idx.query("hello world")
        assert [m.metadata for m in matches] == [1]

    @pytest.mark.parametrize(
        "input_val, expected_str",
        [
            ("a", "a"),
            ("a ", "a"),
            ("\t Café 東京 \u00a0", "Café 東京"),
            (" \t\n", ""),
        ],
    )
    def test_validate_signal_str(self, input_val: str, expected_str: str) -> None:
        from_str = str(RawTextSignal.fromStr(input_val))
        assert self.TYPE.validate_signal_str(input_val) == from_str == expected_str
        assert str(RawTextSignal(input_val)) == expected_str
        if expected_str:
            assert str(RawTextSignal.fromStr(from_str)) == expected_str


@pytest.mark.parametrize(
    "parse", [RawTextSignal, RawTextSignal.fromStr, RawTextSignal.validate_signal_str]
)
def test_raw_text_value_rejects_empty_input(
    parse: t.Callable[[str], t.Union[RawTextSignal, str]],
) -> None:
    with pytest.raises(ValueError, match="empty hash"):
        parse("")


def test_raw_text_value_cannot_be_reassigned() -> None:
    text = "".join(("Café", " notes"))
    signal = RawTextSignal(text)
    with pytest.raises(AttributeError, match="read-only"):
        signal._text = "other text"
    with pytest.raises(AttributeError, match="read-only"):
        del signal._text
    with pytest.raises(AttributeError, match="read-only"):
        RawTextSignal.__init__(signal, "other text")
    assert str(signal) is text


@pytest.mark.parametrize("text", ["\t Café 東京! \n", " \t\n"])
def test_index_query_with_raw_text_value(text: str) -> None:
    idx = LevenshteinLinearSearch.build([(text.strip(), "same"), ("garden", "other")])
    results = idx.query(str(RawTextSignal.fromStr(text)))
    assert results == idx.query(text)
    assert [m.metadata for m in results] == ["same"]
