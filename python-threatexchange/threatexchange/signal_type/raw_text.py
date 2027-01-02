#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the raw text signal type.
"""

from dataclasses import dataclass
import random
import string
import typing as t

from rapidfuzz.distance import Levenshtein

from threatexchange import common
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.text import TextContent
from threatexchange.signal_type import signal_base
from threatexchange.signal_type import index
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)


@dataclass
class RawTextDistance(index.SignalSimilarityInfo):
    """
    Even though we use simple int thresholds, display as a 0-100% match.

    We re-project it onto the length of the query string.
    """

    distance: float
    query_str_len: int

    @property
    def diff_fraction(self) -> float:
        """0.0 -> 1.0 how different query was from target"""
        return min(self.distance, self.query_str_len) / max(1, self.query_str_len)

    @property
    def match_fraction(self) -> float:
        """0.0 -> 1.0 roughly what percent of the string matched"""
        return 1 - self.diff_fraction

    @classmethod
    def from_levenshtein(cls, needle: str, distance: float) -> "RawTextDistance":
        return cls(distance, len(needle))

    def pretty_str(self) -> str:
        return f"{(self.match_fraction) * 100:.0f}%"


@dataclass(frozen=True, slots=True, eq=True)
class RawTextSignal(
    signal_base.SignalType2,
    signal_base.SimpleSignalType,
    signal_base.MatchesStr,
    signal_base.DerivedFromContent,
    HasFbThreatExchangeIndicatorType,
):
    """
    Raw text signal is the same as raw text content: the exact text content.

    Unlike other formats like photos or videos, it is difficult to come
    up with non-reversable hashes of text information which are also effective
    at detecting similar content.
    """

    INDICATOR_TYPE: t.ClassVar[str] = "TEXT_STRING"
    DEFAULT_PCT_DIFF_THRESHOLD: t.ClassVar[float] = 5.0

    text: str

    def __post_init__(self) -> None:
        if not self.text:
            raise ValueError("text must not be empty")
        if self.text != self.text.strip():
            raise ValueError("text must not have leading or trailing whitespace")

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Strip surrounding whitespace and require a non-empty result.

        Case and inner spacing are kept: matching applies
        common.normalize_string() to both sides, so the original text stays
        readable in banks and match output.
        """
        return cls(signal_str.strip())

    @classmethod
    def fromContent(cls, content: ContentType) -> t.Self | None:
        """The text itself, or None if it's blank"""
        if not isinstance(content, TextContent):
            raise ValueError(
                f"Can't read {cls.__name__} from {content.get_name()} content"
            )
        return cls.fromStr(content.value) if content.value.strip() else None

    def compare_signal(
        self, query_signal: t.Self
    ) -> signal_base.SignalComparisonResult:
        # Not compare_hash(), which SimpleSignalType defines as string equality
        return self.matches_str(str(self), str(query_signal))

    def __str__(self) -> str:
        return self.text

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        return str(cls.fromStr(signal_str))

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [TextContent]

    @classmethod
    def matches_str(
        cls,
        signal: str,
        haystack: str,
        pct_diff_threshold: float = DEFAULT_PCT_DIFF_THRESHOLD,
    ) -> signal_base.SignalComparisonResult:
        assert 0 < pct_diff_threshold <= 100
        a = common.normalize_string(signal)
        b = common.normalize_string(haystack)
        max_match_distance = cls._max_match_distance(a, pct_diff_threshold)

        ldiff = abs(len(a) - len(b))

        if ldiff > max_match_distance:
            return signal_base.SignalComparisonResult.from_simple_dist(
                ldiff, max_match_distance
            )

        distance = Levenshtein.distance(a, b)

        return signal_base.SignalComparisonResult(
            distance <= max_match_distance,
            RawTextDistance.from_levenshtein(a, distance),
        )

    @staticmethod
    def _max_match_distance(normalized_signal: str, pct_diff_threshold: float) -> float:
        n = len(normalized_signal)
        return n - n * (100 - pct_diff_threshold) / 100

    @classmethod
    def get_index_cls(cls) -> t.Type[index.SignalTypeIndex]:
        return LevenshteinLinearSearch

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        """
        Generate eight space-separated groups of six lowercase ASCII letters.

        These are synthetic strings, not natural text.
        """
        source = rng if rng is not None else random
        return " ".join(
            "".join(source.choices(string.ascii_lowercase, k=6)) for _ in range(8)
        )

    @staticmethod
    def get_examples() -> t.List[str]:
        return [
            "The quick brown fox jumps over the lazy dog",
            (
                "We the People of the United States, in Order to form a more "
                "perfect Union, establish Justice, ensure domestic "
                "Tranquility, provide for the common defence, promote the "
                "general Welfare, and secure the Blessings of Liberty to "
                "ourselves and our Posterity, do ordain and establish this "
                "Constitution for the United States of America."
            ),
            "bball now?",
        ]


class LevenshteinLinearSearch(index.SignalTypeIndex[index.T]):
    """Linear search over signals normalized once, when they are added."""

    def __init__(self) -> None:
        self.normalized_state: t.List[t.Tuple[str, index.T]] = []

    def add(self, signal_str: str, entry: index.T) -> None:
        self.normalized_state.append((common.normalize_string(signal_str), entry))

    def query(self, query_hash: str) -> t.List[index.IndexMatch[index.T]]:
        # Same result as matches_str on each entry, without its per-entry overhead
        b = common.normalize_string(query_hash)
        len_b = len(b)
        pct = RawTextSignal.DEFAULT_PCT_DIFF_THRESHOLD
        ret = []
        for a, payload in self.normalized_state:
            max_dist = RawTextSignal._max_match_distance(a, pct)
            if abs(len(a) - len_b) > max_dist:
                continue
            distance = Levenshtein.distance(a, b, score_cutoff=int(max_dist))
            if distance <= max_dist:
                ret.append(
                    index.IndexMatch(
                        RawTextDistance.from_levenshtein(a, distance), payload
                    )
                )
        return ret

    def __setstate__(self, d: t.Dict[str, t.Any]) -> None:
        """Implemented for pickle version compatibility."""
        # 1.2.19 => next:
        ### field 'state' (raw signals) replaced by 'normalized_state'
        if "state" in d:
            d["normalized_state"] = [
                (common.normalize_string(s), entry) for s, entry in d.pop("state")
            ]
        self.__dict__ = d
