# Copyright (c) Meta Platforms, Inc. and affiliates.

from io import BytesIO

from threatexchange.signal_type.index import NO_DISTANCE_STR, IndexMatch
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextDistance, RawTextSignal
from threatexchange.signal_type.signal_base import TrivialLinearSearchHashIndex


class _MD5FallbackIndex(TrivialLinearSearchHashIndex[int]):
    _SIGNAL_TYPE = VideoMD5Signal


def test_raw_text_index_uses_stored_signal_threshold() -> None:
    query = "ab" * 9 + "a"  # 19 characters, none repeated in a row
    longer = query + "b"
    index = RawTextSignal.get_index_cls().build(
        [(longer, 1), ("z" * 20, 2), (query, 3), (longer, 4)]
    )

    # One edit is within 5% of the stored length (20), but not the query (19).
    assert index.query(query) == [
        IndexMatch(RawTextDistance(1, 20), 1),
        IndexMatch(RawTextDistance(0, 19), 3),
        IndexMatch(RawTextDistance(1, 20), 4),
    ]


def test_hash_fallback_round_trip() -> None:
    query = VideoMD5Signal.hash_from_bytes(b"test video")
    other = VideoMD5Signal.hash_from_bytes(b"another video")
    entries = [(query, 1), (other, 2), (query, 3)]
    index = _MD5FallbackIndex.build(entries)
    serialized = BytesIO()
    index.serialize(serialized)
    restored = _MD5FallbackIndex.deserialize(BytesIO(serialized.getvalue()))

    assert restored.state == entries
    assert [
        (match.metadata, match.similarity_info.pretty_str())
        for match in restored.query(query_hash=query)
    ] == [(1, NO_DISTANCE_STR), (3, NO_DISTANCE_STR)]
