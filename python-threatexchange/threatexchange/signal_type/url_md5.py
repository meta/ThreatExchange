#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL MD5 signal types.
"""

from dataclasses import dataclass
import typing as t
import hashlib
import random
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.url import URLContent

from threatexchange.signal_type import signal_base
from threatexchange import common
from threatexchange.signal_type.url import URLSignal
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)


@dataclass(frozen=True, slots=True, eq=True)
class UrlMD5Signal(
    signal_base.SignalType2,
    signal_base.SimpleSignalType,
    signal_base.TextHasher,
    HasFbThreatExchangeIndicatorType,
):
    """
    Simple signal type for URL MD5s.
    """

    INDICATOR_TYPE: t.ClassVar[str] = "HASH_URL_MD5"

    as_bytes: bytes

    def __post_init__(self) -> None:
        if len(self.as_bytes) != hashlib.md5().digest_size:
            raise ValueError("URL MD5 hash must be 16 bytes")

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Decode hex text with ``bytes.fromhex`` and require exactly 16 bytes.

        Uppercase digits and ASCII whitespace between byte pairs are allowed.
        """
        return cls(bytes.fromhex(signal_str))

    def __str__(self) -> str:
        return self.as_bytes.hex()

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [URLContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[signal_base.TrivialSignalTypeIndex]:
        return signal_base.TrivialSignalTypeIndex

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """URL MD5 hash contains 32 hexidecimal characters."""
        return str(cls.fromStr(signal_str))

    @classmethod
    def hash_from_str(cls, url: str) -> str:
        encoded_url = common.normalize_url(url)
        url_hash = hashlib.md5(encoded_url)
        return url_hash.hexdigest()

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        """Generate 32 lowercase hex digits without hashing a URL."""
        source = rng if rng is not None else random
        return f"{source.getrandbits(128):032x}"

    @staticmethod
    def get_examples() -> t.List[str]:
        return [UrlMD5Signal.hash_from_str(s) for s in URLSignal.get_examples()]
