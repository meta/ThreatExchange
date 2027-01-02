# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Classify content by matching its signals against banks.

This is the hash -> index -> bank loop as a Classifier, where the labels are
the names of the banks that matched. The indices map signals to bank content
ids (see ISignalTypeIndexStore). A lookup:
1. Hashes the content with each enabled signal type that supports it.
   SignalsContent already holds its signals, so nothing is hashed.
2. Drops the signals of types that are disabled, or that lose the coin flip on
   the type's enabled_ratio (SignalTypeConfig.enabled_for_signal). There is one
   draw per signal.
3. Queries each signal type's index with the signal for that type.
4. Drops content that is disabled (BankContentConfig.enabled).
5. Drops content whose bank loses the coin flip on matching_enabled_ratio.
   There is one draw per query, shared by every bank, as in HMA's lookup().
6. Drops matches in ignore banks, and in the banks that they suppress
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
from threatexchange.content_type.signals import SignalsContent, get_signal
from threatexchange.signal_type.index import (
    NO_DISTANCE_STR,
    SignalSimilarityInfo,
    SignalTypeIndex,
)
from threatexchange.signal_type.signal_base import (
    FileHasher,
    MatchesStr,
    SignalType,
)
from threatexchange.storage.interfaces import (
    BankConfig,
    IBankStore,
    IContentTypeConfigStore,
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
    """

    def __init__(
        self,
        signal_types: ISignalTypeConfigStore,
        content_types: IContentTypeConfigStore,
        indices: ISignalTypeIndexStore,
        banks: IBankStore,
    ) -> None:
        self.signal_types = signal_types
        self.content_types = content_types
        self.indices = indices
        self.banks = banks

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        """Any: see get_supported_content_types() for what an instance supports."""
        return [ContentType]

    def get_supported_content_types(self) -> t.List[t.Type[ContentType]]:
        """
        The enabled content types that an enabled signal type can hash,
        and SignalsContent.

        Types without a backing base have no instances to classify, so
        they're left out. SignalsContent is always supported: it isn't in the
        config store, because it's not a type to enable or disable.
        """
        supported: t.List[t.Type[ContentType]] = [
            config.content_type
            for config in self.content_types.get_content_type_configs().values()
            if config.enabled
            and issubclass(config.content_type, (FileBackedContent, StrBackedContent))
            and self._get_signal_types(config.content_type)
        ]
        return supported + [SignalsContent]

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

        SignalsContent is matched as in match_signals(), without hashing.

        The coin flips are seeded as in match_signals(), so the same content
        gets the same result every time.
        """
        content_type = type(content)
        if content_type not in self.get_supported_content_types():
            raise ValueError(f"Unsupported content type: {content_type.get_name()}")
        if isinstance(content, SignalsContent):
            return self.match_signals(content.signals.values())

        configs = self.signal_types.get_signal_type_configs()
        signals: t.Dict[t.Type[SignalType], str] = {}
        indices: t.Dict[t.Type[SignalType], SignalTypeIndex[int]] = {}
        for signal_type in self._get_signal_types(content_type):
            # Check for an index first, because hashing can be slow
            current = self.indices.get_current_signal_type_index(signal_type)
            if current is None:
                continue
            signal = get_signal(signal_type, content)
            if signal and configs[signal_type.get_name()].enabled_for_signal(signal):
                signals[signal_type] = signal
                indices[signal_type] = current.index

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

        Signals are skipped if their type has no index, isn't enabled, or
        loses the coin flip on its enabled_ratio, which the signal seeds.

        The seed decides only the bank coin flip. By default it's made from the
        signals that aren't skipped, so the same signals get the same result
        every time, and the same one as classify() for content with them.

        Ignore banks are filtered like any other bank (disabled content and
        lost coin flips don't suppress anything), and a hit on any signal type
        suppresses matches from every signal type.

        Without apply_ignore_banks, ignore banks are treated as normal ones:
        they suppress nothing, and their matches are reported. That's for when
        what was ignored matters too, such as to change how it was labeled.
        """
        by_name: t.Dict[str, str] = {}
        for signal in signals:
            name = signal.get_name()
            if name in by_name:
                raise ValueError(
                    f"More than one {name} signal: pass at most one of each type"
                )
            by_name[name] = str(signal)
        # By name, which is the same for a signal type and what
        # to_signal_type2() converts it to. Types that aren't configured are
        # skipped anyway.
        configs = self.signal_types.get_signal_type_configs()
        return self.match_queries(
            {
                configs[name].signal_type: signal_str
                for name, signal_str in by_name.items()
                if name in configs
            },
            seed=seed,
            apply_ignore_banks=apply_ignore_banks,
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
        configs = self.signal_types.get_signal_type_configs()
        indices: t.Dict[t.Type[SignalType], SignalTypeIndex[int]] = {}
        for signal_type, query in queries.items():
            config = configs.get(signal_type.get_name())
            if config is None or not config.enabled_for_signal(query):
                continue
            current = self.indices.get_current_signal_type_index(signal_type)
            if current is not None:
                indices[signal_type] = current.index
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
        by_bank: t.Dict[str, t.List[BankMatch]] = {}
        suppressed: t.Set[str] = set()
        for content in self.banks.bank_content_get(hits):
            if not content.enabled:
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


def _is_closer(a: SignalSimilarityInfo, b: SignalSimilarityInfo) -> bool:
    try:
        return a < b
    except TypeError:
        return False  # Not every similarity info can be ordered
