# Copyright (c) Meta Platforms, Inc. and affiliates.

import io
import pathlib
import random
import typing as t

from threatexchange.signal_type.md5 import VideoMD5Index, VideoMD5Signal
from threatexchange.signal_type.signal_base import TrivialSignalTypeIndex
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


def test_index_matches_trivial_index() -> None:
    rng = random.Random(0)
    md5s = [VideoMD5Signal.get_random_signal(rng) for _ in range(500)]
    # The same MD5 can be in several banks
    entries = [(s, i) for i, s in enumerate(md5s + rng.choices(md5s, k=500))]

    expected = TrivialSignalTypeIndex.build(entries)
    index = VideoMD5Index.build(entries[:700])
    index.add_all(entries[700:-1])
    index.add(*entries[-1])
    buffer = io.BytesIO()
    index.serialize(buffer)
    buffer.seek(0)
    restored = VideoMD5Index.deserialize(buffer)

    for query in md5s + VideoMD5Signal.get_examples():
        actual = sorted(m.metadata for m in restored.query(query))
        assert actual == sorted(m.metadata for m in expected.query(query)), query


def test_index_skips_invalid_md5() -> None:
    a, b = VideoMD5Signal.get_examples()
    index = VideoMD5Index.build([(a, 1), ("not an md5", 2), (b, 3)])
    assert [m.metadata for m in index.query(a)] == [1]
    assert [m.metadata for m in index.query(b)] == [3]
