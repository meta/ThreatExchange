# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import typing as t

import pytest

from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashCompareCase,
    THashValidateCase,
)

TEST_FILE = pathlib.Path(__file__).parents[3] / "data" / "sample-b.jpg"


class TestVideoSHA256Signal(SignalTypeAutoTest):
    TYPE = VideoSHA256Signal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        sha256 = VideoSHA256Signal.get_examples()[0]
        return [
            sha256,
            (f" {sha256.upper()} ", sha256),  # Normalized to stripped lowercase
            ("", ValueError),
            ("a" * 63, ValueError),
            ("a" * 65, ValueError),
            ("g" * 64, ValueError),
            ("0 0" + "aa" * 31, ValueError),  # Whitespace inside a byte
            ("aa" * 31, ValueError),
            ("aa" * 33, ValueError),
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        a, b = VideoSHA256Signal.get_examples()
        return [(a, a), (a, b, False)]

    def get_hash_from_file_cases(self) -> t.Iterable[t.Tuple[pathlib.Path, str]]:
        return [
            (
                TEST_FILE,
                "b5b0799616df52d475a3968dc7e54f1d0724c912244ffa6175bc786375dd7298",
            )
        ]


def test_constructor_requires_32_bytes() -> None:
    assert str(VideoSHA256Signal(bytes(32))) == "00" * 32
    for size in (0, 16, 31, 33):
        with pytest.raises(ValueError):
            VideoSHA256Signal(bytes(size))
