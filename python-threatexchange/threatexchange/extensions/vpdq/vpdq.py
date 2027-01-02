# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the vpdq signal type.
"""

from threatexchange.extensions.vpdq.vpdq_util import (
    VPDQ_INDEX_MATCH_THRESHOLD_PERCENT,
    VpdqCompactFeature,
    json_to_vpdq,
    vpdq_to_json,
    VPDQ_DISTANCE_THRESHOLD,
    VPDQ_QUERY_MATCH_THRESHOLD_PERCENT,
    VPDQ_QUALITY_THRESHOLD,
    hash_file_compact,
)
from threatexchange.extensions.vpdq.vpdq_brute_matcher import match_VPDQ_hash_brute
from dataclasses import dataclass
import pathlib
import typing as t
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type import signal_base
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.extensions.vpdq.vpdq_index import VPDQSimilarityInfo, VPDQIndex


@dataclass(frozen=True, slots=True, eq=True)
class VPDQSignal(
    signal_base.SignalType2, signal_base.SimpleSignalType, signal_base.FileHasher
):
    """
    Simple signal type for video using VPDQ.

    VPDQ hashes frames of a video with PDQ. The signal string is a JSON list
    with one string per hashed frame, as VpdqCompactFeature serializes it:
    "<pdq hex>,<quality 0-100>,<timestamp in seconds>", for example

        ["f8f8...9b22,100,0.0", "f8f8...9b22,100,1.0", ...]

    Read about VPDQ at https://github.com/meta/ThreatExchange/tree/main/vpdq
    """

    features: t.Tuple[VpdqCompactFeature, ...]

    def __post_init__(self) -> None:
        # An empty signal can't match anything, and compare_hash() would
        # divide by zero on it
        if not self.features:
            raise ValueError("VPDQ signal has no frames")
        for feature in self.features:
            feature.assert_valid()

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Parse a JSON list of frame strings, see VpdqCompactFeature.from_str().

        Hex digits may be uppercase, and the JSON may have any whitespace.
        """
        return cls(tuple(json_to_vpdq(signal_str)))

    def __str__(self) -> str:
        return vpdq_to_json(list(self.features))

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [VideoContent]

    @classmethod
    def get_index_cls(cls):
        return VPDQIndex

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """@see fromStr()"""
        return str(cls.fromStr(signal_str))

    @classmethod
    def hash_from_file(cls, path: pathlib.Path, seconds_per_hash: float = 1) -> str:
        return vpdq_to_json(hash_file_compact(str(path), seconds_per_hash))

    @classmethod
    def compare_hash(
        cls,
        hash1: str,
        hash2: str,
        query_match_pct_thresh: float = VPDQ_QUERY_MATCH_THRESHOLD_PERCENT,
        compare_match_pct_thresh: float = VPDQ_INDEX_MATCH_THRESHOLD_PERCENT,
    ) -> signal_base.SignalComparisonResult:
        vpdq_hash1 = json_to_vpdq(hash1)
        vpdq_hash2 = json_to_vpdq(hash2)
        match_percent = match_VPDQ_hash_brute(
            vpdq_hash1,
            vpdq_hash2,
            VPDQ_QUALITY_THRESHOLD,
            VPDQ_DISTANCE_THRESHOLD,
        )
        return signal_base.SignalComparisonResult(
            (
                match_percent.query_match_percent >= query_match_pct_thresh
                and match_percent.compared_match_percent >= compare_match_pct_thresh
            ),
            VPDQSimilarityInfo(
                match_percent.query_match_percent, match_percent.compared_match_percent
            ),
        )

    @staticmethod
    def get_examples() -> t.List[str]:
        from_pdq_sample = [
            VpdqCompactFeature(pdq_hash, 100, float(timestamp))
            for timestamp, pdq_hash in enumerate(PdqSignal.get_examples())
        ]
        return [vpdq_to_json(from_pdq_sample)]
