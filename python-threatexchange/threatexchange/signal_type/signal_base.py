# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Core abstractions for signal types.
"""

import abc
import enum
import pathlib
import random
import typing as t

from threatexchange import common
from threatexchange.content_type import content_base
from threatexchange.signal_type import index


class SignalComparisonResult(t.NamedTuple):
    match: bool
    distance: index.SignalSimilarityInfo

    @classmethod
    def from_bool_only(cls, matches: bool) -> "SignalComparisonResult":
        """For SignalTypes with no distance"""
        return cls.from_match_only() if matches else cls.from_no_match_only()

    @classmethod
    def from_match_only(cls) -> "SignalComparisonResult":
        """For SignalTypes with no distance"""
        return cls(True, index.SignalSimilarityInfo())

    @classmethod
    def from_no_match_only(cls) -> "SignalComparisonResult":
        """For SignalTypes with no distance"""
        return cls(False, index.SignalSimilarityInfo())

    @classmethod
    def from_simple_dist(
        cls, dist: index.CT, threshold: index.CT
    ) -> "SignalComparisonResult":
        """For SignalTypes with simple distance"""
        return cls(
            dist <= threshold,
            index.SignalSimilarityInfoWithSingleDistance[index.CT](dist),
        )

    @classmethod
    def from_dist(
        cls, dist: index.SignalSimilarityInfo, threshold: index.SignalSimilarityInfo
    ) -> "SignalComparisonResult":
        """For SignalTypes w"""
        return cls(
            dist <= threshold,
            dist,
        )


class SignalType(abc.ABC):
    """
    Core abstraction for different signal types.

    A signal type is an intermediate representation of content that can be used
    to match against similar or identical content. Sometimes called a "hash"
    depending on the underlying technology used.

    A signal can be used to tell if candidate piece of content is a "match" to
    the signal, which is the basis for known content matching in this library.

    Requirements for implementations:
      * Signal types must have a simple, short name that is globally unique in
        a runtime
      * All signal types must have a simple string serialization
      * The signal may accept multiple string serializations, but should only
        emit one form (e.g. a binary serialization may accept both octal and
        hex, but should only emit hex)
      * An instance of this class represents a validated instance of the signal,
        but callers should not depend on any specific implementation, and should
        prefer __str__/fromStr over pickle.

    Connection with different Exchange serializations:
      * Exchanges may use different serializations for how to send that signal
        during upload. Most implementations use Meta's ThreatExchange
        serialization.
      * There are a variety of strategies you can use when implementing a new
        interface - which one we recommend depends on whether the implementation
        is in this library (1P) or not (3P):
          * [For 3P exchange on 1P signal types] Exchange knows about signal:
            The interface imports SignalTypes, and special cases during export.
          * [For 3P signals on 1P exchanges] Signal types know about exchanges:
            The exchange interface exposes a mixin helper to denote there is
            an exchange specialization for this class.

        For 3P exchanges, this means you probably want to both 1P specialize
        and expose a mixin.


    This class additionally helps translates ThreatDescriptors into the correct
    representation to do matching, as well as serialize that representation
    into a compact form.


    """

    __slots__ = ()

    @classmethod
    def get_name(cls) -> str:
        """A compact name in lower_with_underscore style (used in filenames)"""
        return common.class_name_to_human_name(cls.__name__, "Signal")

    @classmethod
    @abc.abstractmethod
    def get_content_types(cls) -> t.List[t.Type[content_base.ContentType]]:
        """Which content types this Signal applies to (usually just one)"""
        pass

    @classmethod
    @abc.abstractmethod
    def get_index_cls(cls) -> t.Type[index.SignalTypeIndex]:
        """Return the index class that handles this signal type"""
        # Confused about which one to start with?
        # Make a subclass of:
        #   1. TrivialLinearSearchHashIndex: Just use compare_hash
        #   2. TrivialLinearSearchMatchIndex: If you are MatchesStr
        # Or if you only support exact matching (like MD5):
        #   3. TrivialSignalTypeIndex
        pass

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """
        Return a normalized version the signal or throws an exception if malformed
        """
        if not signal_str:
            raise ValueError("empty hash")
        return signal_str.strip()

    @staticmethod
    @abc.abstractmethod
    def get_examples() -> t.List[str]:
        """
        Return example signals, which can be used for tests or demos.

        Strings returned by this class are automatically pulled in by the
        StaticSampleSignalExchangeAPI, which it will "fetch" and build
        indices for if the Signal is enabled.
        """
        return []

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        """
        Return a random value from get_examples().

        Reuse a seeded Random for a reproducible sequence without changing the
        module-level random state. Omitting rng or passing None uses that state.
        The default raises ValueError if the signal type has no examples.
        Override this method to generate synthetic signals instead of sampling.
        """
        examples = cls.get_examples()
        if not examples:
            raise ValueError(f"{cls.__name__} has no example signals to sample")
        return random.choice(examples) if rng is None else rng.choice(examples)

    # ==== Experimental Instance-based methods ====

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        [EXPERIMENTAL] Get an instance of the class from a string serialization.

        It must accept at least what validate_signal_str() returns.

        This method will switch to being required in 2.x.x. To require it now,
        extend SignalType2.
        """
        raise NotImplementedError()

    def compare_content(
        self, content: content_base.ContentType
    ) -> SignalComparisonResult:
        """
        [EXPERIMENTAL] Compare this signal to a piece of content.

        This instance is the signal that would be banked or indexed, and the
        content is what would be looked up in that index.

        Planned to replace MatchesStr.matches_str().

        By default, types with the DerivedFromContent mixin compare to the
        content's own signal, and content without one doesn't match. Other types
        need to override this, and raise NotImplementedError until they do.

        Raises ValueError for a kind of content this can't read at all.
        """
        # This default can't be on DerivedFromContent: signal types list
        # SignalType first in their bases, so this method would hide it.
        if not isinstance(self, DerivedFromContent):
            raise NotImplementedError()
        signal = self.fromContent(content)
        if signal is None:
            return SignalComparisonResult.from_no_match_only()
        return self.compare_signal(signal)


class SignalType2(SignalType):
    """
    A SignalType whose instances work, which 2.x.x will require of all of them.

    New signal types should extend this. In 2.x.x, these methods will be abstract
    on SignalType instead, and this class will go away.

    The CLI only handles these, and mypy checks that. Older signal types from
    extensions are converted as they're loaded: see signal_type_1to2.py.

    Types that aren't DerivedFromContent also need to override
    compare_content(), which has no default for them.
    """

    __slots__ = ()

    @classmethod
    @abc.abstractmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Get an instance of the class from a string serialization.

        It must accept at least what validate_signal_str() returns.
        """
        # Python only checks for abstract methods when making an instance
        raise NotImplementedError()

    @abc.abstractmethod
    def __str__(self) -> str:
        """The normalized string serialization, which fromStr() accepts"""
        raise NotImplementedError()


class DerivedFromContent(metaclass=abc.ABCMeta):
    """
    A mixin for SignalTypes that are computed from a single piece of content.

    For its type, the signal is equivalent to the content: matching the signal
    gives the same result as matching the content. Content has at most one
    signal of each such type. For example, a photo has one PDQ hash, and the
    signal for a URL is the URL itself.

    This means that a signal can be stored instead of the content, which is
    usually much larger, and used later in its place. For example, to:
      * Match content from history, without having kept the content
      * Replay past matches, such as against newly banked signals or with a
        different threshold
      * Bank the signal of content that turns out to be harmful

    Signals that are authored instead don't have this property. For example, a
    trend query matches text, but can't be computed from the text it matches,
    so matching that text again needs the text itself.
    """

    # Not a subclass of SignalType: existing signal types list SignalType before
    # FileHasher in their bases, which Python rejects if FileHasher is one too.
    #
    # ABCMeta rather than abc.ABC, to not make the MRO of the hashers longer: by
    # that length, mypy would infer [VideoMD5Signal, VideoSHA256Signal] to be a
    # list of BytesHasher instead of SignalType.

    __slots__ = ()

    @classmethod
    @abc.abstractmethod
    def fromContent(cls, content: content_base.ContentType) -> t.Self | None:
        """
        Return the content's signal, or None if it doesn't have one.

        For example, a photo without enough detail has no PDQ signal.

        Raises ValueError for a kind of content this can't read at all. Callers
        should pick content that fits SignalType.get_content_types(), because
        not every mismatch is detected.
        """

    @abc.abstractmethod
    def compare_signal(self, query_signal: t.Self) -> SignalComparisonResult:
        """
        [EXPERIMENTAL] Compare this signal to the signal of a piece of content.

        A signal of this kind is equivalent to its content, so this is a more
        compact form of SignalType.compare_content(): it gives the same result
        without needing the content. That allows, for example, replaying matches
        from stored signals.

        The order matters. This instance (self) is the signal that would be
        banked or indexed, and query_signal is the one that would be looked up
        in that index. Some types aren't symmetric: for example, how far apart
        raw_text signals can be depends on the length of the banked one.

        Implementations define what a match is for the signal type, at its
        default threshold. The index class should return the same matches, and
        can use a faster algorithm. Both signals must be of the same type, which
        callers ensure: it isn't checked at runtime.

        Planned to replace FileHasher.compare_hash().
        """


class FileHasher(DerivedFromContent):
    """
    This class can hash files.

    Planned to be deprecated in 2.x.x: new signal types should extend
    DerivedFromContent and implement its methods instead.
    """

    __slots__ = ()

    @classmethod
    @abc.abstractmethod
    def compare_hash(cls, hash1: str, hash2: str) -> SignalComparisonResult:
        """
        Compare the distance of two hashes, the key operation for matching.

        Note that this can just be a reference/helper, and the efficient
        version of the algorithm can live in the index class.
        """
        pass

    @classmethod
    @abc.abstractmethod
    def hash_from_file(cls, file: pathlib.Path) -> str:
        """
        Get a string representation of the hash from a file.

        If a hash cannot be generated, empty string should be returned.
        """
        pass

    @classmethod
    def fromContent(cls, content: content_base.ContentType) -> t.Self | None:
        """
        Hash the file of any file-backed content, such as FileContent.

        This needs SignalType.fromStr(), which is still optional in 1.x.x.
        """
        if not isinstance(content, content_base.FileBackedContent):
            raise ValueError(
                f"Can't read {cls.__name__} from {content.get_name()} content"
            )
        return cls._from_hash(cls.hash_from_file(content.path))

    def compare_signal(self, query_signal: t.Self) -> SignalComparisonResult:
        """
        Lets existing hashers be compared as instances, with no changes.

        While compare_hash() is still required, put the comparison there, so that
        both give the same result. Override this only to get that result faster,
        such as by using parsed fields instead of parsing the strings again.
        """
        return self.compare_hash(str(self), str(query_signal))

    @classmethod
    def _from_hash(cls, hash_str: str) -> t.Self | None:
        """Convert what the hash_from_*() methods return"""
        if not hash_str:
            return None
        assert issubclass(cls, SignalType), f"{cls.__name__} is not a SignalType"
        return cls.fromStr(hash_str)


class TextHasher(FileHasher):
    """
    This class can turn text into intermediary representations (hashes)
    """

    @classmethod
    @abc.abstractmethod
    def hash_from_str(cls, text: str) -> str:
        """
        Get a string representation of the hash from a string.

        If a hash cannot be generated, empty string should be returned.
        """
        pass

    @classmethod
    def hash_from_file(cls, file: pathlib.Path) -> str:
        return cls.hash_from_str(file.read_text())

    @classmethod
    def fromContent(cls, content: content_base.ContentType) -> t.Self | None:
        """Hash the string of string-backed content, or the text in a file"""
        if isinstance(content, content_base.StrBackedContent):
            return cls._from_hash(cls.hash_from_str(content.value))
        return super().fromContent(content)


class MatchesStr(abc.ABC):
    @classmethod
    @abc.abstractmethod
    def matches_str(cls, signal: str, haystack: str) -> SignalComparisonResult:
        """
        Compare the signal and text, the key operation for matching.

        Note that this can just be a reference/helper, and the efficient
        version of the algorithm can live in the index class.
        """
        pass


class BytesHasher(FileHasher):
    """
    This class can hash bytes.

    Planned to be deprecated in 2.x.x: new signal types should extend
    DerivedFromContent and implement its methods instead.
    """

    __slots__ = ()

    @classmethod
    @abc.abstractmethod
    def hash_from_bytes(cls, bytes_: bytes) -> str:
        """
        Get a string representation of the hash from bytes.

        If a hash cannot be generated, empty string should be returned.
        """
        pass

    @classmethod
    def hash_from_file(cls, file: pathlib.Path) -> str:
        return cls.hash_from_bytes(file.read_bytes())


class SimpleSignalType(SignalType):
    """
    Dead simple implementation for loading/storing a SignalType.

    Assumes that the signal type can easily merge on a string.
    """

    __slots__ = ()

    @classmethod
    def compare_hash(cls, hash1: str, hash2: str) -> SignalComparisonResult:
        return SignalComparisonResult.from_bool_only(hash1 == hash2)


class TrivialSignalTypeIndex(index.SignalTypeIndex[index.T]):
    """
    Index that does only exact matches
    """

    def __init__(self) -> None:
        self.state: t.Dict[str, t.List[index.T]] = {}

    def query(self, query: str) -> t.List[index.IndexMatch[index.T]]:
        return [
            index.IndexMatch(index.SignalSimilarityInfo(), meta)
            for meta in self.state.get(query, [])
        ]

    def add(self, signal_str: str, entry: index.T) -> None:
        l = self.state.get(signal_str)
        if not l:
            l = []
            self.state[signal_str] = l
        l.append(entry)


class _LinearSearchIndex(index.SignalTypeIndex[index.T]):
    def __init__(self) -> None:
        self.state: t.List[t.Tuple[str, index.T]] = []

    def query(self, query_hash: str) -> t.List[index.IndexMatch[index.T]]:
        ret = []
        for signal, payload in self.state:
            res = self._compare_signal(signal, query_hash)
            if res.match:
                ret.append(index.IndexMatch(res.distance, payload))
        return ret

    def add(self, signal_str: str, entry: index.T) -> None:
        self.state.append((signal_str, entry))

    def _compare_signal(self, signal: str, query_hash: str) -> SignalComparisonResult:
        raise NotImplementedError


class TrivialLinearSearchHashIndex(_LinearSearchIndex[index.T]):
    """
    Index that does a linear search and serializes with pickle

    O(n) is the best n, clearly.
    """

    # You'll have to override with each usecase, because I wasn't sure
    # If pickle would behave expectedly here
    _SIGNAL_TYPE: t.Type[FileHasher]

    def _compare_signal(self, signal: str, query_hash: str) -> SignalComparisonResult:
        return self._SIGNAL_TYPE.compare_hash(signal, query_hash)


class TrivialLinearSearchMatchIndex(_LinearSearchIndex[index.T]):
    """
    Index that does a linear search and serializes with pickle

    O(n) is the best n, clearly.
    """

    # You'll have to override with each usecase
    _SIGNAL_TYPE: t.Type[MatchesStr]

    def __init__(self) -> None:
        super().__init__()
        assert issubclass(self._SIGNAL_TYPE, MatchesStr)

    def _compare_signal(self, signal: str, query_hash: str) -> SignalComparisonResult:
        return self._SIGNAL_TYPE.matches_str(signal, query_hash)


class CanGenerateRandomSignal(metaclass=abc.ABCMeta):
    """
    A mixin for SignalTypes that can generate plausible fake data on demand.

    This compatibility mixin will be removed in a future version.
    """

    __slots__ = ()

    @classmethod
    @abc.abstractmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        """
        Generate a random valid signal for this SignalType.

        Pass a seeded Random and reuse it across calls for a reproducible
        sequence. The supplied generator's state advances without consuming
        module-level randomness.
        """


class SimilarityLevel(enum.Enum):
    """
    How similar a generated signal should be to the signal it was derived from.

    Each SignalType decides what concrete distance each level maps to, but the
    levels are ordered from most similar to least similar, and the two
    *_DEFAULT_* levels are defined relative to that SignalType's default match
    threshold (e.g. the default for compare_hash()).
    """

    # Almost identical, e.g. a re-encode or tiny edit of the same content
    NEAR_DUPLICATE = "near_duplicate"
    # Clearly the same content, comfortably inside the default match threshold
    CLOSE = "close"
    # The furthest signal that still matches at the default threshold
    MAX_DEFAULT_MATCH_DIST = "max_default_match_dist"
    # The closest signal that does not match at the default threshold
    MIN_DEFAULT_NONMATCHING_DIST = "min_default_nonmatching_dist"
    # Well outside the default threshold, unlikely to be considered related
    FAR = "far"


class CanGenerateSimilarSignal(metaclass=abc.ABCMeta):
    """
    A mixin for SignalTypes that can generate a fake signal at a controlled
    similarity to an existing signal.

    Unlike SignalType.get_random_signal(), this method uses an existing signal
    as the point of comparison when testing or benchmarking match thresholds.
    """

    __slots__ = ()

    @classmethod
    @abc.abstractmethod
    def get_similar_signal(
        cls,
        signal_str: str,
        *,
        similarity: SimilarityLevel = SimilarityLevel.CLOSE,
    ) -> str:
        """
        Generate a valid signal at the given similarity to signal_str.

        signal_str must already be a valid signal for this SignalType
        (i.e. it would pass validate_signal_str()).

        Output is random, so repeated calls with the same arguments will
        usually return different signals at the same similarity.
        """
