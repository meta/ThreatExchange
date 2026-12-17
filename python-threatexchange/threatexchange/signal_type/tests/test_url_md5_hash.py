# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashCompareCase,
    THashValidateCase,
)
from threatexchange.signal_type.url_md5 import UrlMD5Signal

URL_TEST_MD5 = "e359430911fe80c2dd526d3cca21da30"


class TestUrlMD5Signal(SignalTypeAutoTest):
    TYPE = UrlMD5Signal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        return [
            URL_TEST_MD5,
            (f" {URL_TEST_MD5} ", URL_TEST_MD5),
            ("", ValueError),
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        other = UrlMD5Signal.get_examples()[0]
        return [(URL_TEST_MD5, URL_TEST_MD5), (URL_TEST_MD5, other, False)]

    def get_hashes_from_str_cases(self) -> t.Iterable[t.Tuple[str, str]]:
        return [
            ("www.facebook.com/?user=123", URL_TEST_MD5),
            # The scheme is dropped before hashing
            ("https://www.facebook.com/?user=123", URL_TEST_MD5),
        ]
