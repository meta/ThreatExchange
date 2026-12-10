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
    content. Empty input is rejected before stripping, so whitespace-only input
    still serializes as an empty string.
    """

    __slots__ = ("_payload",)

    INDICATOR_TYPE = "HASH_URL_MD5"

    def __init__(self, signal_str: str) -> None:
        text = super().validate_signal_str(signal_str)
        if not isinstance(text, str):
            raise TypeError("URL MD5 signal must normalize to a str")
        # Keep str subclasses intact if legacy validation returned one.
        self._payload = (
            bytes.fromhex(text)
            if type(text) is str and _CANONICAL_MD5.fullmatch(text)
            else text
        )

    def __str__(self) -> str:
        payload = self._payload
        return payload if isinstance(payload, str) else payload.hex()

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        return str(cls(signal_str))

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
