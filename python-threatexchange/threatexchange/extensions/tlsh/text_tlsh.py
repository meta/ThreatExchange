# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the text TLSH signal type.
"""

from dataclasses import dataclass
import typing as t
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.text import TextContent

from threatexchange.signal_type import signal_base
from threatexchange.signal_type.raw_text import RawTextSignal

import tlsh

TLSH_CONFIDENT_MATCH_THRESHOLD = 30
EXPECT_TLSH_HASH_LENGTH = 72
# The version prefix of TLSH hashes in the current format
TLSH_VERSION_PREFIX = "T1"
TLSH_HASH_BYTES = (EXPECT_TLSH_HASH_LENGTH - len(TLSH_VERSION_PREFIX)) // 2


@dataclass(frozen=True, slots=True, eq=True)
class TextTLSHSignal(
    signal_base.SignalType2, signal_base.SimpleSignalType, signal_base.TextHasher
):
    """
    Simple signal type for text using TLSH.

    Read about TLSH at https://github.com/trendmicro/tlsh
    """

    INDICATOR_TYPE: t.ClassVar[str] = "HASH_TEXT_TLSH"

    # The hash after the version prefix
    as_bytes: bytes

    def __post_init__(self) -> None:
        if len(self.as_bytes) != TLSH_HASH_BYTES:
            raise ValueError(f"TLSH hash must be {TLSH_HASH_BYTES} bytes")

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        "T1" followed by 70 hex digits, decoded with ``bytes.fromhex``.

        Surrounding whitespace, lowercase digits and ASCII whitespace between
        byte pairs are allowed.
        """
        signal_str = signal_str.strip()
        if not signal_str.startswith(TLSH_VERSION_PREFIX):
            raise ValueError(f"TLSH hash must start with {TLSH_VERSION_PREFIX}")
        return cls(bytes.fromhex(signal_str[len(TLSH_VERSION_PREFIX) :]))

    def __str__(self) -> str:
        return TLSH_VERSION_PREFIX + self.as_bytes.hex().upper()

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [TextContent]

    @classmethod
    def get_index_cls(cls) -> t.Type["TLSHIndex"]:
        return TLSHIndex

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """'T1' followed 70 hexidecimal characters. Total length 72 characters."""
        return str(cls.fromStr(signal_str))

    @classmethod
    def hash_from_str(cls, text: str) -> str:
        hash_str = str(tlsh.hash(text.encode()))
        if hash_str == "TNULL":  # Likely too short
            return ""
        return hash_str

    @classmethod
    def compare_hash(
        cls,
        hash1: str,
        hash2: str,
        tlsh_threshold: int = TLSH_CONFIDENT_MATCH_THRESHOLD,
    ) -> signal_base.SignalComparisonResult:
        dist: int = tlsh.diffxlen(hash1, hash2)
        return signal_base.SignalComparisonResult.from_simple_dist(dist, tlsh_threshold)

    @staticmethod
    def get_examples() -> t.List[str]:
        hashes = (TextTLSHSignal.hash_from_str(s) for s in RawTextSignal.get_examples())
        # Skip the texts too short to hash
        return [h for h in hashes if h]


class TLSHIndex(signal_base.TrivialLinearSearchHashIndex):
    """Compares the query against every signal with TextTLSHSignal.compare_hash()"""

    _SIGNAL_TYPE = TextTLSHSignal
