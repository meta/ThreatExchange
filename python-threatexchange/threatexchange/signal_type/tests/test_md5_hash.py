# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import typing as t

from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashCompareCase,
    THashValidateCase,
)

TEST_FILE = pathlib.Path(__file__).parents[3] / "data" / "sample-b.jpg"


class TestVideoMD5Signal(SignalTypeAutoTest):
    TYPE = VideoMD5Signal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        md5 = VideoMD5Signal.get_examples()[0]
        return [
            md5,
            (f" {md5.upper()} ", md5),  # Normalized to stripped lowercase
            ("", ValueError),
            ("a" * 31, ValueError),
            ("a" * 33, ValueError),
            ("g" * 32, ValueError),
            ("0 0" + "aa" * 15, ValueError),  # Whitespace inside a byte
            ("aa" * 15, ValueError),
            ("aa" * 17, ValueError),
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        a, b = VideoMD5Signal.get_examples()
        return [(a, a), (a, b, False)]

    def get_hash_from_file_cases(self) -> t.Iterable[t.Tuple[pathlib.Path, str]]:
        return [(TEST_FILE, "d35c785545392755e7e4164457657269")]
