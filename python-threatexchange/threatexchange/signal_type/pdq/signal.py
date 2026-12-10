# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the Photo PDQ signal type.
"""

import typing as t
import re
import random

from threatexchange.signal_type.pdq.pdq_hasher import pdq_from_bytes
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.signal_type import signal_base
from threatexchange.signal_type.signal_base import SimilarityLevel
from threatexchange.signal_type.pdq.pdq_utils import (
    BITS_IN_PDQ,
    simple_distance,
    pdq_with_hamming_distance,
    PDQ_CONFIDENT_MATCH_THRESHOLD,
)
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)
from threatexchange.signal_type.pdq.pdq_index import PDQIndex

_PDQ_TEXT_PATTERN = re.compile(r"[0-9a-f]{64}\n?")


class PdqSignal(
    bytes,
    signal_base.SimpleSignalType,
    signal_base.BytesHasher,
    HasFbThreatExchangeIndicatorType,
    signal_base.CanGenerateSimilarSignal,
):
    """
    PDQ is an open source photo similarity algorithm.

    Unlike MD5s, which are sensitive to single pixel differences, PDQ has
    a concept of "distance" and can detect when content is visually similar.
    This property tends to make it much more effective at finding images that
    a human would claim are the same, but also opens the door for false
    positives.

    Which distance to use can differ based on the type of content being
    searched for. While the PDQ documentation suggests certain thresholds,
    they can sometimes vary depending on what you are comparing against.

    Instances are immutable 32-byte values without instance attributes or
    weak references. Construct from lowercase hex text or packed bytes, and
    use ``str`` to produce canonical lowercase hex. ``fromStr`` also accepts
    the wider text syntax supported by ``bytes.fromhex``.
    """

    # All supporting signal bases must be slotted for this value to have no dict.
    __slots__ = ()

    def __new__(cls, packed: str | bytes) -> t.Self:
        """
        Construct from legacy validator text or 32 packed bytes in display order.

        One trailing newline is accepted in text for legacy compatibility;
        it is not part of the packed hash or its string representation.
        """
        # Use the runtime type so a bytes subclass cannot claim to be text.
        if issubclass(type(packed), str):
            text = t.cast(str, packed)
            if not _PDQ_TEXT_PATTERN.fullmatch(text):
                raise ValueError("invalid PDQ hash")
            payload = bytes.fromhex(text)
        else:
            # Normalize bytes subclasses without invoking their conversion overrides.
            payload = bytes.__bytes__(t.cast(bytes, packed))
            if len(payload) != BITS_IN_PDQ // 8:
                raise ValueError("PDQ hash must be 32 bytes")
        return super().__new__(cls, payload)

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Decode hex text with ``bytes.fromhex`` and require exactly 32 bytes.

        Uppercase digits and ASCII whitespace between byte pairs are allowed.
        """
        return cls(bytes.fromhex(signal_str))

    def __str__(self) -> str:
        return self.hex()

    INDICATOR_TYPE = "HASH_PDQ"

    # This may need to be updated (TODO make more configurable)
    # Images with less than quality 50 are too unreliable to match on
    QUALITY_THRESHOLD = 50

    # Hamming distance used by get_similar_signal() for each SimilarityLevel.
    # For reference, two unrelated random hashes average 128 bits apart.
    SIMILARITY_LEVEL_DISTANCES: t.ClassVar[t.Mapping[SimilarityLevel, int]] = {
        SimilarityLevel.NEAR_DUPLICATE: 3,
        SimilarityLevel.CLOSE: 8,
        SimilarityLevel.MAX_DEFAULT_MATCH_DIST: PDQ_CONFIDENT_MATCH_THRESHOLD,
        SimilarityLevel.MIN_DEFAULT_NONMATCHING_DIST: PDQ_CONFIDENT_MATCH_THRESHOLD + 1,
        SimilarityLevel.FAR: 90,
    }

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [PhotoContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[PDQIndex]:
        return PDQIndex

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """Validate legacy PDQ text and return canonical lowercase hex."""
        if not issubclass(type(signal_str), str):
            raise TypeError("PDQ hash text must be a string")
        return str(cls(signal_str))

    @classmethod
    def compare_hash(
        cls,
        hash1: str,
        hash2: str,
        pdq_dist_threshold: int = PDQ_CONFIDENT_MATCH_THRESHOLD,
    ) -> signal_base.SignalComparisonResult:
        dist = simple_distance(hash1, hash2)
        return signal_base.SignalComparisonResult.from_simple_dist(
            dist, pdq_dist_threshold
        )

    @classmethod
    def hash_from_bytes(cls, bytes_: bytes) -> str:
        pdq_hash, quality = pdq_from_bytes(bytes_)
        if quality < cls.QUALITY_THRESHOLD:
            return ""
        return pdq_hash

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        # Generate a random hexadecimal string of length 64
        source = rng if rng is not None else random
        return f"{source.randrange(16**64):064x}"

    @classmethod
    def get_similar_signal(
        cls,
        signal_str: str,
        *,
        similarity: SimilarityLevel = SimilarityLevel.CLOSE,
        distance: int | None = None,
    ) -> str:
        """
        Returns a random PDQ hash a fixed hamming distance from signal_str.

        The distance comes from SIMILARITY_LEVEL_DISTANCES for `similarity`,
        unless `distance` (an exact hamming distance, 0-256) is given, in
        which case `similarity` is ignored.
        """
        signal_str = cls.validate_signal_str(signal_str)
        if distance is None:
            distance = cls.SIMILARITY_LEVEL_DISTANCES[similarity]
        return pdq_with_hamming_distance(signal_str, distance)

    @staticmethod
    def get_examples() -> t.List[str]:
        return [
            # pdq/data/bridge-mods
            "f8f8f0cee0f4a84f06370a22038f63f0b36e2ed596621e1d33e6b39c4e9c9b22",
            "f8f8f0cee0f4a84f06370a2a038f63f0b36e26d596621e1d33e6b39c4e9c9b22",
            "f8f8f0cee0f4a84f0637022a038f67f0b36e26d596621e1d33e6b39c4e9c9b22",
            "f8f8f0cee0f4a84f06370a2a068f67f0b36e26d596621e1d33e6339c4e9c9b22",
            "f8f8f0cee0f4a84f06370a22038f67f0b36e2ed596221e1d33e6b39c4e9c9b22",
            "f8f8f0cee0f4a84f0e370a22038f67f0b36e2ed596221e1d33e6b39c4a9c9b22",
            "d8f8f0cec0f4a84f8e370a22038f67f0b36a2ed597231e1d72e6b39c4a9c9b22",
            "f8f8f0cee0f4a84f06370a22038f67f0b36e2ed596621e1d33e6339c4e9c9b22",
            "d0f8f1ccc0f4a84d0a370a3a228f67f0b36e2ed5b6623e1d33e6339c4e9c9b22",
            "d8f8f1eec0f4a84f0e37022a078f63f0b36e2ed596621e1d33e6239c4e9c9b22",
            "d8f8f0cec4f4a84f0637022a078f67f0b36e2ee5b6621e1d33e6239c4e9c9b22",
            "d8f8f0cec0f4a84f0637022a278f67f0b36e2ed596621e1d33e6339c4e9c9b22",
            # pdq/data/misc-images
            "e64cc9d91c623882f8d1f1d9a398e78c9f199b3bd83924f2b7e11e0bf861b064",
            "6227401f601ff4ccafcc9fad4b0d95d371a2eb7265a3285234d228ca94deeb2d",
            # Github invertocat - https://github.com/logos
            "c186f9619659658c4b6916daf934496985f4259c72c39676ab9edb631c3c349c",
            # Github octocat - https://github.com/logos
            "62c9789627838f69f23cf98c29e37836d61c87c31c59587c4b49a783f496725c",
            # https://github.com/meta/ThreatExchange/issues/1609 - bad entry
            # "00000000000000000000000000000000",
        ]
