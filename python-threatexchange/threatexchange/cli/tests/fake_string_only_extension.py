# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
An extension as they were written before SignalType2.

Don't make these types extend it: this tests the conversion for types that
don't. Delete this in 2.x.x.
"""

import typing as t

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.text import TextContent
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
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


class LowerSignalExchange(StaticSampleSignalExchangeAPI):
    """Refers to its own signal class, rather than the one it's given"""

    @classmethod
    def get_name(cls) -> str:
        return "lower_api"

    @classmethod
    def naive_convert_to_signal_type(
        cls,
        signal_types: t.Sequence[t.Type[SignalType]],
        collab: CollaborationConfigBase,
        fetched: t.Mapping[t.Any, t.Any],
    ) -> t.Dict[t.Type[SignalType], t.Dict[str, FetchedSignalMetadata]]:
        if not any(issubclass(s, LowerSignal) for s in signal_types):
            return {}
        return {
            LowerSignal: {
                signal: metadata
                for (name, signal), metadata in fetched.items()
                if name == LowerSignal.get_name()
            }
        }


TX_MANIFEST = ThreatExchangeExtensionManifest(
    signal_types=(LowerSignal, ContainsSignal), apis=(LowerSignalExchange,)
)
