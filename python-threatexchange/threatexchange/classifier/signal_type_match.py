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
5. Drops matches in banks that the ignore policy says are suppressed by a
   bank the input hit.

Ignore banks are a convention of the caller (the CLI's are in
cli/bank_names.py), so the policy is passed in rather than built in here.
"""

from dataclasses import dataclass, field
import pathlib
import random
import tempfile
import typing as t

from threatexchange.classifier.classifier import (
    ClassificationInfo,
    ClassificationResult,
    Classifier,
)
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type.index import (
    NO_DISTANCE_STR,
    SignalSimilarityInfo,
    SignalTypeIndex,
)
from threatexchange.signal_type.signal_base import (
    BytesHasher,
    FileHasher,
    MatchesStr,
    SignalType,
    TextHasher,
)
from threatexchange.storage.interfaces import (
    IBankStore,
    ISignalTypeConfigStore,
    ISignalTypeIndexStore,
)

# bank name -> the names of the banks whose hits suppress its matches.
IgnorePolicy = t.Callable[[str], t.Iterable[str]]

# Content types whose content_val is the content itself, instead of a path.
_STR_CONTENT_TYPES: t.Tuple[t.Type[ContentType], ...] = (TextContent, URLContent)
_FILE_CONTENT_TYPES: t.Tuple[t.Type[ContentType], ...] = (PhotoContent, VideoContent)


def no_ignore_banks(bank_name: str) -> t.Iterable[str]:
    """The default IgnorePolicy: nothing is suppressed."""
    return ()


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

    Only banks that match are in the result: there are no negative labels.
    """

    def __init__(
        self,
        signal_types: ISignalTypeConfigStore,
        indices: ISignalTypeIndexStore,
        banks: IBankStore,
        ignore_policy: IgnorePolicy = no_ignore_banks,
    ) -> None:
        self.signal_types = signal_types
        self.indices = indices
        self.banks = banks
        self.ignore_policy = ignore_policy

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        """
        Every content type this knows how to read.

        Which ones can match depends on the enabled signal types, which are
        only known to an instance.
        """
        return [*_FILE_CONTENT_TYPES, *_STR_CONTENT_TYPES]

    @classmethod
    def get_with_default_settings(cls) -> t.Self:
        """Not supported: there are no default stores to match against."""
        raise NotImplementedError(
            f"{cls.__name__} needs signal type, index and bank stores: "
            "construct it directly"
        )

    def classify(
        self, content_type: t.Type[ContentType], content_val: str
    ) -> ClassificationResult[BankMatchInfo]:
        """
        Hash the content and match it against the banks.

        For photos and videos, content_val is the path of a local file. For
        text and URLs, it is the text or URL itself.

        The bank coin flip is seeded with the content's signals, so the same
        content gets the same result every time.
        """
        content: t.Union[str, pathlib.Path]
        if content_type in _STR_CONTENT_TYPES:
            content = content_val
        elif content_type in _FILE_CONTENT_TYPES:
            content = pathlib.Path(content_val)
        else:
            raise ValueError(f"Unsupported content type: {content_type.get_name()}")

        signals: t.Dict[t.Type[SignalType], str] = {}
        indices: t.Dict[t.Type[SignalType], SignalTypeIndex[int]] = {}
        enabled = self.signal_types.get_enabled_signal_types_for_content_type(
            content_type
        )
        for signal_type in enabled.values():
            # Check for an index first, because hashing can be slow
            index = self.indices.get_signal_type_index(signal_type)
            if index is None:
                continue
            signal = _get_signal(signal_type, content)
            if signal:
                signals[signal_type] = signal
                indices[signal_type] = index

        seed = "\n".join(sorted(f"{s.get_name()} {v}" for s, v in signals.items()))
        return self._match(signals, indices, seed)

    def match_signals(
        self,
        signals: t.Mapping[t.Type[SignalType], str],
        *,
        seed: t.Optional[t.Union[int, str]] = None,
    ) -> ClassificationResult[BankMatchInfo]:
        """
        Match signals that are already computed, without hashing any content.

        Signals of types without an index are skipped. The signal types don't
        need to be enabled: that only controls what classify() hashes.

        The seed makes the bank coin flip repeatable: pass something derived
        from the content (for example one of its hashes) so that the same
        content gets the same result every time. Without a seed, the draw is
        random.

        Ignore banks are filtered like any other bank (disabled content and
        lost coin flips don't suppress anything), and a hit on any signal type
        suppresses matches from every signal type. Whether an ignore bank's
        own hits are reported is up to the policy: a bank in its own policy
        list suppresses itself.
        """
        indices: t.Dict[t.Type[SignalType], SignalTypeIndex[int]] = {}
        for signal_type in signals:
            index = self.indices.get_signal_type_index(signal_type)
            if index is not None:
                indices[signal_type] = index
        return self._match(signals, indices, seed)

    def _match(
        self,
        signals: t.Mapping[t.Type[SignalType], str],
        indices: t.Mapping[t.Type[SignalType], SignalTypeIndex[int]],
        seed: t.Optional[t.Union[int, str]],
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

        # random() is in [0, 1), so a ratio of 0.0 never matches and 1.0
        # always does. HMA compares with ratio >= coinflip, which lets 0.0
        # through on a draw of exactly 0.0.
        coinflip = random.Random(seed).random()
        by_bank: t.Dict[str, t.List[BankMatch]] = {}
        for content in self.banks.bank_content_get(hits):
            if not content.enabled:
                continue
            if not coinflip < content.bank.matching_enabled_ratio:
                continue
            by_bank.setdefault(content.bank.name, []).extend(hits[content.id])

        return ClassificationResult(
            {
                bank_name: BankMatchInfo(is_match=True, matches=matches)
                for bank_name, matches in by_bank.items()
                if not any(b in by_bank for b in self.ignore_policy(bank_name))
            }
        )


def _is_closer(a: SignalSimilarityInfo, b: SignalSimilarityInfo) -> bool:
    try:
        return a < b
    except TypeError:
        return False  # Not every similarity info can be ordered


def _get_signal(
    signal_type: t.Type[SignalType], content: t.Union[str, pathlib.Path]
) -> str:
    """
    Return what to query the signal type's index with.

    That is empty if the content has no signal of this type, for example a
    photo below the PDQ quality threshold.
    """
    if issubclass(signal_type, MatchesStr):
        # These are matched against the text itself, not a hash of it
        return content if isinstance(content, str) else content.read_text()
    if not issubclass(signal_type, FileHasher):
        return ""  # Can't be generated from content
    if isinstance(content, pathlib.Path):
        return signal_type.hash_from_file(content)
    if issubclass(signal_type, TextHasher):
        return signal_type.hash_from_str(content)
    if issubclass(signal_type, BytesHasher):
        return signal_type.hash_from_bytes(content.encode())
    with tempfile.NamedTemporaryFile() as tmp:
        tmp.write(content.encode())
        tmp.flush()
        return signal_type.hash_from_file(pathlib.Path(tmp.name))
