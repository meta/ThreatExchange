#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL MD5 signal types.
"""

import typing as t
import hashlib
import random
import re
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.url import URLContent

from threatexchange.signal_type import signal_base
from threatexchange import common
from threatexchange.signal_type.url import URLSignal
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)

_CANONICAL_MD5 = re.compile(r"[0-9a-f]{32}")


class UrlMD5Signal(
    signal_base.SimpleSignalType,
    signal_base.TextHasher,
    HasFbThreatExchangeIndicatorType,
):
    """
    Simple signal type for URL MD5s.

    Canonical lowercase digests are stored as 16 packed bytes. Other legacy
    values keep their stripped text so serialization preserves case and non-hex
    content. ``fromStr`` rejects empty input before stripping, so nonempty
    whitespace-only input still serializes as an empty string.
    """

    __slots__ = ("_payload",)

    INDICATOR_TYPE = "HASH_URL_MD5"

    def __init__(self, payload: bytes | str) -> None:
        """Store a 16-byte digest or already-normalized legacy text."""
        if type(payload) is not bytes and issubclass(type(payload), bytes):
            payload = bytes.__bytes__(t.cast(bytes, payload))
        if type(payload) is bytes:
            if len(payload) != 16:
                raise ValueError("packed URL MD5 digest must be 16 bytes")
        elif not issubclass(type(payload), str):
            raise TypeError("URL MD5 payload must be packed bytes or text")
        self._payload = payload

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """Parse a signal string using the existing URL MD5 validation rules."""
        text = cls.validate_signal_str(signal_str)
        if not issubclass(type(text), str):
            raise TypeError("URL MD5 signal must normalize to a str")
        # Keep str subclasses intact if legacy validation returned one.
        if type(text) is str and _CANONICAL_MD5.fullmatch(text):
            return cls(bytes.fromhex(text))
        return cls(text)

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
