# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import re

import pytest

from threatexchange.signal_type.trend_query import TrendQueryIndex, TrendQuerySignal


@pytest.mark.parametrize(
    "query",
    [
        ' \n{"not": [], "and": [{"or": ["caf\\u00e9"]}], "label": "menu"} \n',
        '{"and":[{"or":["regex-/peach(es)?/"]}],"not":["pie"]}',
        '{"and": [], "not": []}',
    ],
)
def test_verified_value_preserves_json_text(query: str) -> None:
    signal = TrendQuerySignal.fromStr(query)
    assert str(signal) == query
    assert str(TrendQuerySignal(str(signal))) == query
    assert TrendQuerySignal.validate_signal_str(query) == str(signal)


@pytest.mark.parametrize(
    ("query", "error"),
    [
        ('{"and": [], "not": []', json.JSONDecodeError),
        ('{"and": []}', KeyError),
        ('{"and":[{"or":["regex-/pear(/"]}],"not":[]}', re.error),
    ],
)
def test_verified_value_rejects_invalid_query(
    query: str, error: type[Exception]
) -> None:
    with pytest.raises(error):
        TrendQuerySignal(query)
    with pytest.raises(error):
        TrendQuerySignal.fromStr(query)
    with pytest.raises(error):
        TrendQuerySignal.validate_signal_str(query)


def test_verified_text_cannot_be_replaced_or_deleted() -> None:
    original = '{"and":[{"or":["pear"]}],"not":[]}'
    signal = TrendQuerySignal(original)

    with pytest.raises(AttributeError):
        signal._signal_str = ""
    with pytest.raises(AttributeError):
        del signal._signal_str
    with pytest.raises(AttributeError):
        TrendQuerySignal.__init__(signal, ' {"and":[],"not":[]} ')
    with pytest.raises(json.JSONDecodeError):
        TrendQuerySignal.__init__(signal, "")

    assert str(signal) == original


def test_verified_query_preserves_matching_and_index_results() -> None:
    query = (
        '{"and":[{"or":["apple","regex-/peach(es)?/"]},{"or":["ripe"]}],'
        '"not":["pie"]}'
    )
    other_query = '{"and":[{"or":["ripe"]}],"not":[]}'
    raw_entries = [(query, 1), (query, 2), (other_query, 3)]
    raw_index = TrendQueryIndex.build(raw_entries)
    verified_index = TrendQueryIndex.build(
        (str(TrendQuerySignal(text)), value) for text, value in raw_entries
    )

    for haystack, expected in [
        ("ripe apple", [1, 2, 3]),
        ("ripe peaches", [1, 2, 3]),
        ("ripe pineapple", [3]),
        ("ripe apple pie", [3]),
        ("apple", []),
    ]:
        result = TrendQuerySignal.matches_str(str(TrendQuerySignal(query)), haystack)
        assert result.match == (1 in expected)
        assert [match.metadata for match in raw_index.query(haystack)] == expected
        assert [match.metadata for match in verified_index.query(haystack)] == expected
