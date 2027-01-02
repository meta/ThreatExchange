#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL signal type.
"""

from dataclasses import dataclass
import random
import typing as t

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.url import URLContent
from threatexchange.signal_type import index, signal_base
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)


@dataclass(frozen=True, slots=True, eq=True)
class URLSignal(
    signal_base.SignalType2,
    signal_base.SimpleSignalType,
    signal_base.MatchesStr,
    signal_base.DerivedFromContent,
    HasFbThreatExchangeIndicatorType,
):
    """
    Wrapper around URL links, such as https://github.com/
    """

    INDICATOR_TYPE: t.ClassVar[t.Set[str]] = {"URI", "RAW_URI"}

    url: str

    def __post_init__(self) -> None:
        if not self.url:
            raise ValueError("URL must not be empty")
        if self.url != self.url.strip():
            raise ValueError("URL must not have leading or trailing whitespace")

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Strip surrounding whitespace and require a non-empty result.

        The URL is otherwise kept as given. Matching normalizes both sides.
        """
        return cls(signal_str.strip())

    @classmethod
    def fromContent(cls, content: ContentType) -> t.Self | None:
        """The URL itself"""
        if not isinstance(content, URLContent):
            raise ValueError(
                f"Can't read {cls.__name__} from {content.get_name()} content"
            )
        return cls.fromStr(content.value)

    def compare_signal(
        self, query_signal: t.Self
    ) -> signal_base.SignalComparisonResult:
        # Not compare_hash(), which SimpleSignalType defines as string equality
        return self.matches_str(str(self), str(query_signal))

    def __str__(self) -> str:
        return self.url

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        return str(cls.fromStr(signal_str))

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [URLContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[index.SignalTypeIndex]:
        return URLIndex

    @classmethod
    def matches_str(
        cls, signal: str, haystack: str
    ) -> signal_base.SignalComparisonResult:
        return signal_base.SignalComparisonResult.from_bool_only(
            _normalize(signal) == _normalize(haystack)
        )

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        """Generate a synthetic HTTPS URL on the reserved example.invalid domain."""
        source = rng if rng is not None else random
        return f"https://example.invalid/{source.getrandbits(64):016x}"

    @staticmethod
    def get_examples() -> t.List[str]:
        return ["https://developers.facebook.com/docs/threat-exchange/reference/apis/"]

    @classmethod
    def normalize_fb_threatexchange_indicator(
        cls, tx_type: str, tx_indicator: str, tx_tag: t.Optional[str]
    ) -> str:
        if tx_type == "UNCLICKABLE_URL" and tx_indicator.startswith("[h]"):
            return f"h{tx_indicator[3:]}"
        # dataclass(slots=True) replaces the class, which breaks super() with
        # no arguments on Python 3.11 and 3.12
        return super(URLSignal, cls).normalize_fb_threatexchange_indicator(
            tx_type, tx_indicator, tx_tag
        )


class URLIndex(signal_base.TrivialSignalTypeIndex[index.T]):
    """Finds URLs that are the same once normalized (see URLContent)."""

    def query(self, query: str) -> t.List[index.IndexMatch[index.T]]:
        return super().query(_normalize(query))

    def add(self, signal_str: str, entry: index.T) -> None:
        super().add(_normalize(signal_str), entry)


def _normalize(url: str) -> str:
    """Exchanges can have signals that aren't valid URLs: those match exactly."""
    try:
        return URLContent.fromStr(url).normalized()
    except ValueError:
        return url
