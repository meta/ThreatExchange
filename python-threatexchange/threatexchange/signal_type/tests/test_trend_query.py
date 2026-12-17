# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import re
import typing as t

from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashValidateCase,
    TMatchesStrCase,
)
from threatexchange.signal_type.trend_query import TrendQuerySignal

FRUIT_QUERY = (
    '{"and":[{"or":["apple","regex-/peach(es)?/"]},{"or":["ripe"]}],' '"not":["pie"]}'
)


class TestTrendQuerySignal(SignalTypeAutoTest):
    TYPE = TrendQuerySignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        return [
            # The original JSON text is kept as is, whitespace and all
            ' \n{"not": [], "and": [{"or": ["caf\\u00e9"]}], "label": "menu"} \n',
            '{"and":[{"or":["regex-/peach(es)?/"]}],"not":["pie"]}',
            '{"and": [], "not": []}',
            ('{"and": [], "not": []', json.JSONDecodeError),
            ('{"and": []}', KeyError),
            ('{"and":[{"or":["regex-/pear(/"]}],"not":[]}', re.error),
        ]

    def get_matches_str_cases(self) -> t.Iterable[TMatchesStrCase]:
        return [
            (FRUIT_QUERY, "ripe apple"),
            (FRUIT_QUERY, "ripe peaches"),
            (FRUIT_QUERY, "ripe pineapple", False),  # Terms match whole words
            (FRUIT_QUERY, "ripe apple pie", False),
            (FRUIT_QUERY, "apple", False),
            ('{"and":[{"or":["ripe"]}],"not":[]}', "ripe apple pie"),
        ]
