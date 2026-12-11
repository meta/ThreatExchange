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
            raise ValueError(
                f"{cls.__name__} has no example signals to sample")
        return random.choice(examples) if rng is None else rng.choice(examples)

    # ==== Experimental Instance-based methods ====

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        [EXPERIMENTAL] Get an instance of the class from a string serialization.

        It must accept at least what validate_signal_str() returns.

        This method will switch to being required in 2.x.x
        """
        raise NotImplementedError()


class FileHasher(abc.ABC):
    """
    This class can hash files.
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
