# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Classify content by matching its signals against banks.

This is the hash -> index -> bank loop as a Classifier, where the labels are
the names of the banks that matched. The indices map signals to bank content
ids (see ISignalTypeIndexStore). A lookup:
1. Hashes the content with each enabled signal type that supports it.
2. Queries each signal type's index with the signal for that type.
3. Drops content that is disabled (BankContentConfig.enabled).
4. Drops content whose bank loses the coin flip on matching_enabled_ratio.
   There is one draw per query, shared by every bank, as in HMA's lookup().
   With an exchange store, the bank of a disabled exchange is dropped too.
5. Drops matches in ignore banks, and in the banks that they suppress
   (BankConfig.suppresses).
"""

from dataclasses import dataclass, field
import random
import typing as t

from threatexchange.classifier.classifier import (
    ClassificationInfo,
    ClassificationResult,
    Classifier,
)
from threatexchange.content_type.content_base import (
    ContentType,
    FileBackedContent,
    StrBackedContent,
)
from threatexchange.signal_type.index import (
    NO_DISTANCE_STR,
    SignalSimilarityInfo,
    SignalTypeIndex,
)
from threatexchange.signal_type.signal_base import (
    FileHasher,
    MatchesStr,
    SignalType,
    TextHasher,
)
from threatexchange.storage.interfaces import (
    BankConfig,
    IBankStore,
    IContentTypeConfigStore,
    ISignalExchangeStore,
    ISignalTypeConfigStore,
    ISignalTypeIndexStore,
)


@dataclass(frozen=True)
class BankMatch:
    """One bank content that matched, on one signal type."""

    bank_content_id: int
    signal_type: t.Type[SignalType]
    similarity_info: SignalSimilarityInfo


@dataclass
class BankMatchInfo(ClassificationInfo):
    """The matches in one bank."""

    matches: t.List[BankMatch] = field(default_factory=list)

    def weight_str(self) -> str:
        """
        The closest match for each signal type, such as "pdq:2/video_md5".

        Signal types without a distance show only their name.
        """
        best: t.Dict[str, SignalSimilarityInfo] = {}
        for match in self.matches:
            name = match.signal_type.get_name()
            if name not in best or _is_closer(match.similarity_info, best[name]):
                best[name] = match.similarity_info
        return "/".join(
            (
                name
                if info.pretty_str() == NO_DISTANCE_STR
                else f"{name}:{info.pretty_str()}"
            )
            for name, info in best.items()
        )


class SignalTypeMatchClassifier(Classifier):
    """
    Labels content with the names of the banks it matches.

    Which content it supports comes from the enabled content and signal types
    in the config stores, so types from extensions work too.

    Only banks that match are in the result: there are no negative labels.

    Each exchange has a bank with its name. With exchanges, a disabled
    exchange's bank doesn't match, whatever its matching_enabled_ratio.
    """

    def __init__(
        self,
        signal_types: ISignalTypeConfigStore,
        content_types: IContentTypeConfigStore,
        indices: ISignalTypeIndexStore,
        banks: IBankStore,
        exchanges: t.Optional[ISignalExchangeStore] = None,
    ) -> None:
        self.signal_types = signal_types
        self.content_types = content_types
        self.indices = indices
        self.banks = banks
        self.exchanges = exchanges

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        """Any: see get_supported_content_types() for what an instance supports."""
        return [ContentType]

    def get_supported_content_types(self) -> t.List[t.Type[ContentType]]:
        """
        The enabled content types that an enabled signal type can hash.

        Types without a backing base have no instances to classify, so
        they're left out.
        """
        return [
            config.content_type
            for config in self.content_types.get_content_type_configs().values()
            if config.enabled
            and issubclass(config.content_type, (FileBackedContent, StrBackedContent))
            and self._get_signal_types(config.content_type)
        ]

    def _get_signal_types(
        self, content_type: t.Type[ContentType]
    ) -> t.List[t.Type[SignalType]]:
        enabled = self.signal_types.get_enabled_signal_types_for_content_type(
            content_type
        )
        return [s for s in enabled.values() if issubclass(s, (FileHasher, MatchesStr))]

    @classmethod
    def get_default_enabled_ratio(cls) -> float:
        """On: it only reads local stores, so it's cheap and safe to run."""
        return 1.0

    @classmethod
    def get_with_default_settings(cls) -> t.Self:
        """Not supported: there are no default stores to match against."""
        raise NotImplementedError(
            f"{cls.__name__} needs config, index and bank stores: "
            "construct it directly"
        )

    def classify(self, content: ContentType) -> ClassificationResult[BankMatchInfo]:
        """
        Hash the content and match it against the banks.

        The bank coin flip is seeded as in match_signals(), so the same content
        gets the same result every time.
        """
        content_type = type(content)
        if content_type not in self.get_supported_content_types():
            raise ValueError(f"Unsupported content type: {content_type.get_name()}")

        signals: t.Dict[t.Type[SignalType], str] = {}
        indices: t.Dict[t.Type[SignalType], SignalTypeIndex[int]] = {}
        for signal_type in self._get_signal_types(content_type):
            # Check for an index first, because hashing can be slow
            index = self.indices.get_signal_type_index(signal_type)
            if index is None:
                continue
            signal = _get_signal(signal_type, content)
            if signal:
                signals[signal_type] = signal
                indices[signal_type] = index

        return self._match(signals, indices)

    def match_signals(
        self,
        signals: t.Iterable[SignalType],
        *,
        seed: t.Optional[t.Union[int, str]] = None,
        apply_ignore_banks: bool = True,
    ) -> ClassificationResult[BankMatchInfo]:
        """
        Match signals that are already computed, without hashing any content.

        Each signal is a SignalType instance (for example from fromStr()), and
        its index is queried with str(signal). Pass at most one signal of each
        type: a repeat raises ValueError.

        Signals of types without an index are skipped. The signal types don't
        need to be enabled: that only controls what classify() hashes.

        The seed decides the bank coin flip. By default it's made from the
        signals that have an index, so the same signals get the same result
        every time, and the same one as classify() for content with them.

        Ignore banks are filtered like any other bank (disabled content and
        lost coin flips don't suppress anything), and a hit on any signal type
        suppresses matches from every signal type.

        Without apply_ignore_banks, ignore banks are treated as normal ones:
        they suppress nothing, and their matches are reported. That's for when
        what was ignored matters too, such as to change how it was labeled.
        """
        signal_strs: t.Dict[t.Type[SignalType], str] = {}
        for signal in signals:
            signal_type = type(signal)
            if signal_type in signal_strs:
                raise ValueError(
                    f"More than one {signal_type.get_name()} signal: "
                    "pass at most one of each type"
                )
            signal_strs[signal_type] = str(signal)
        return self.match_queries(
            signal_strs, seed=seed, apply_ignore_banks=apply_ignore_banks
        )

    def match_queries(
        self,
        queries: t.Mapping[t.Type[SignalType], str],
        *,
        seed: t.Optional[t.Union[int, str]] = None,
        apply_ignore_banks: bool = True,
    ) -> ClassificationResult[BankMatchInfo]:
        """
        As match_signals(), with what to query each type's index with.

        That's str(signal), except for MatchesStr types, which are queried
        with the text to match rather than a signal.
        """
        indices: t.Dict[t.Type[SignalType], SignalTypeIndex[int]] = {}
        for signal_type in queries:
            index = self.indices.get_signal_type_index(signal_type)
            if index is not None:
                indices[signal_type] = index
        return self._match(
            queries, indices, seed=seed, apply_ignore_banks=apply_ignore_banks
        )

    def _match(
        self,
        signals: t.Mapping[t.Type[SignalType], str],
        indices: t.Mapping[t.Type[SignalType], SignalTypeIndex[int]],
        *,
        seed: t.Optional[t.Union[int, str]] = None,
        apply_ignore_banks: bool = True,
    ) -> ClassificationResult[BankMatchInfo]:
        # A content id that hits through several signal types is reported
        # once per signal type.
        hits: t.Dict[int, t.List[BankMatch]] = {}
        for signal_type, index in indices.items():
            seen: t.Set[int] = set()
            for index_match in index.query(signals[signal_type]):
                content_id = index_match.metadata
                # Each content holds one signal per type, so a repeat here
                # would be the index returning the same entry twice.
                if content_id in seen:
                    continue
                seen.add(content_id)
                hits.setdefault(content_id, []).append(
                    BankMatch(content_id, signal_type, index_match.similarity_info)
                )
        if not hits:
            return ClassificationResult({})

        if seed is None:
            seed = "\n".join(sorted(f"{s.get_name()} {signals[s]}" for s in indices))
        # random() is in [0, 1), so a ratio of 0.0 never matches and 1.0
        # always does. HMA compares with ratio >= coinflip, which lets 0.0
        # through on a draw of exactly 0.0.
        coinflip = random.Random(seed).random()
        disabled = self._disabled_exchanges()
        by_bank: t.Dict[str, t.List[BankMatch]] = {}
        suppressed: t.Set[str] = set()
        for content in self.banks.bank_content_get(hits):
            if not content.enabled or content.bank.name in disabled:
                continue
            if not coinflip < content.bank.matching_enabled_ratio:
                continue
            if apply_ignore_banks and content.bank.suppresses:
                suppressed |= content.bank.suppresses
                continue
            by_bank.setdefault(content.bank.name, []).extend(hits[content.id])

        if BankConfig.ALL_BANKS in suppressed:
            return ClassificationResult({})
        return ClassificationResult(
            {
                bank_name: BankMatchInfo(is_match=True, matches=matches)
                for bank_name, matches in by_bank.items()
                if bank_name not in suppressed
            }
        )

    def _disabled_exchanges(self) -> t.Set[str]:
        """The names of disabled exchanges, whose banks don't match."""
        if self.exchanges is None:
            return set()
        return {
            name
            for name, collab in self.exchanges.exchanges_get().items()
            if not collab.enabled
        }


def _is_closer(a: SignalSimilarityInfo, b: SignalSimilarityInfo) -> bool:
    try:
        return a < b
    except TypeError:
        return False  # Not every similarity info can be ordered


def _get_signal(signal_type: t.Type[SignalType], content: ContentType) -> str:
    """
    Return what to query the signal type's index with.

    That is empty if the content has no signal of this type, for example a
    photo below the PDQ quality threshold.
    """
    if isinstance(content, StrBackedContent):
        if issubclass(signal_type, MatchesStr):
            return content.value  # Matched against the text itself, not a hash of it
        assert issubclass(signal_type, TextHasher)
        return signal_type.hash_from_str(content.value)
    assert isinstance(content, FileBackedContent)
    assert issubclass(signal_type, FileHasher)
    return signal_type.hash_from_file(content.path)
