# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Signal types as extensions wrote them before instance methods were added.

Don't add fromStr() or __str__() here: this tests the compatibility for types
without them. Delete this in 2.x.x.
"""

import typing as t

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.text import TextContent
from threatexchange.extensions.manifest import ThreatExchangeExtensionManifest
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import (
    MatchesStr,
    SignalComparisonResult,
    SignalType,
    SimpleSignalType,
    TextHasher,
    TrivialLinearSearchMatchIndex,
    TrivialSignalTypeIndex,
)


class LowerSignal(SimpleSignalType, TextHasher):
    """A hash of text, which doesn't define validate_signal_str() either"""

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [TextContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[SignalTypeIndex]:
        return TrivialSignalTypeIndex

    @classmethod
    def hash_from_str(cls, text: str) -> str:
        return text.strip().lower()

    @staticmethod
    def get_examples() -> t.List[str]:
        return ["a lower example", "another example"]


class ContainsSignal(SignalType, MatchesStr):
    """Authored to match text, so it can't be computed from it"""

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [TextContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[SignalTypeIndex]:
        return ContainsIndex

    @classmethod
    def matches_str(cls, signal: str, haystack: str) -> SignalComparisonResult:
        return SignalComparisonResult.from_bool_only(signal in haystack)

    @staticmethod
    def get_examples() -> t.List[str]:
        return ["needle"]


class ContainsIndex(TrivialLinearSearchMatchIndex):
    _SIGNAL_TYPE = ContainsSignal


TX_MANIFEST = ThreatExchangeExtensionManifest(
    signal_types=(LowerSignal, ContainsSignal)
)
