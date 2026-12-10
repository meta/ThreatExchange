#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL MD5 signal types.
"""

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


class UrlMD5Signal(
    signal_base.SimpleSignalType,
    signal_base.TextHasher,
    HasFbThreatExchangeIndicatorType,
):
    """
    Simple signal type for URL MD5s.
    """

    __slots__ = ("_payload",)

    INDICATOR_TYPE = "HASH_URL_MD5"

    def __init__(self, packed: bytes) -> None:
        packed = bytes.__bytes__(packed)
        if len(packed) != 16:
            raise ValueError("packed URL MD5 digest must be 16 bytes")
        self._payload: bytes | str = packed

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """Parse text without changing the spelling returned by legacy validation."""
        text = cls.validate_signal_str(signal_str)
        if type(text) is str and len(text) == 32:
            try:
                packed = bytes.fromhex(text)
            except ValueError:
                pass
            else:
                if packed.hex() == text:
                    return cls(packed)

        # Legacy text cannot go through the packed-digest constructor.
        value = object.__new__(cls)
        value._payload = text
        return value

    def __str__(self) -> str:
        payload = self._payload
        return payload if isinstance(payload, str) else payload.hex()

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [URLContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[signal_base.TrivialSignalTypeIndex]:
        return signal_base.TrivialSignalTypeIndex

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
