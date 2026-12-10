# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the text TLSH signal type.
"""

import re
import typing as t
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.text import TextContent

from threatexchange.signal_type import index, signal_base
from threatexchange.signal_type.raw_text import RawTextSignal

import tlsh

TLSH_CONFIDENT_MATCH_THRESHOLD = 30
EXPECT_TLSH_HASH_LENGTH = 72


class TextTLSHSignal(signal_base.SimpleSignalType, signal_base.TextHasher):
    """
    Simple signal type for text using TLSH.

    Read about TLSH at https://github.com/trendmicro/tlsh
    """

    __slots__ = ("_signal_str",)

    INDICATOR_TYPE = "HASH_TEXT_TLSH"
    _SIGNAL_PATTERN = re.compile(r"^T1[0-9A-F]{70}$")

    def __init__(self, signal_str: str) -> None:
        """Verify the T1 text format without re-encoding the hash."""
        if type(signal_str) is not str:
            # Store the actual string, not a subclass's custom __str__ result.
            signal_str = str.__str__(signal_str)
        # Keep the legacy `$` behavior: one final newline is accepted and kept.
        if not self._SIGNAL_PATTERN.match(signal_str):
            raise ValueError("invalid TLSH hash")
        self._signal_str = signal_str

    def __setattr__(self, name: str, value: object) -> None:
        if name == "_signal_str" and hasattr(self, name):
            raise AttributeError("a verified TLSH hash cannot be replaced")
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        if name == "_signal_str":
            raise AttributeError("a verified TLSH hash cannot be deleted")
        super().__delattr__(name)

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """Parse a T1 hash, preserving a single trailing newline if present."""
        return cls(signal_str)

    def __str__(self) -> str:
        return self._signal_str

    @classmethod
    def get_index_cls(cls) -> t.Type[index.SignalTypeIndex]:
        # Implement the abstract method to allow construction, but preserve the
        # inherited stub's behavior: this extension has no default index.
        return super().get_index_cls()

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [TextContent]

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """Verify and return the original T1 hash text."""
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
        return [TextTLSHSignal.hash_from_str(s) for s in RawTextSignal.get_examples()]
