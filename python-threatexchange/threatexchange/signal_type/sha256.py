#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the SHA256 signal types.
"""

from dataclasses import dataclass
import hashlib
import pathlib
import typing as t
import random

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.video import VideoContent
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)
from threatexchange.signal_type import signal_base


@dataclass(frozen=True, slots=True, eq=True)
class VideoSHA256Signal(
    signal_base.SignalType2,
    signal_base.SimpleSignalType,
    signal_base.BytesHasher,
    HasFbThreatExchangeIndicatorType,
):
    """
    Simple signal type for Video SHA256s.

    SHA256 is a cryptographic hash function similar to MD5,
    but less prone to collisions.

    Two videos with the same SHA256 hash are very likely the same video pixel for pixel.
    """

    INDICATOR_TYPE: t.ClassVar[t.Dict[str, t.Optional[str]]] = {
        "HASH_VIDEO_SHA256": None,
        "HASH_SHA256": "media_type_video",
    }

    as_bytes: bytes

    def __post_init__(self) -> None:
        if len(self.as_bytes) != hashlib.sha256().digest_size:
            raise ValueError("SHA256 hash must be 32 bytes")

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Decode hex text with ``bytes.fromhex`` and require exactly 32 bytes.

        Uppercase digits and ASCII whitespace between byte pairs are allowed.
        """
        return cls(bytes.fromhex(signal_str))

    def __str__(self) -> str:
        return self.as_bytes.hex()

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [VideoContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[signal_base.TrivialSignalTypeIndex]:
        return signal_base.TrivialSignalTypeIndex

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """SHA256 hash contains 64 hexidecimal characters."""
        return str(cls.fromStr(signal_str))

    @classmethod
    def hash_from_file(cls, path: pathlib.Path) -> str:
        file_hash = hashlib.sha256()
        blocksize = 8192
        with open(path, "rb") as f:
            chunk = f.read(blocksize)
            while chunk:
                file_hash.update(chunk)
                chunk = f.read(blocksize)
        return file_hash.hexdigest()

    @classmethod
    def hash_from_bytes(cls, bytes_: bytes) -> str:
        bytes_hash = hashlib.sha256()
        bytes_hash.update(bytes_)
        return bytes_hash.hexdigest()

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        source = rng if rng is not None else random
        return f"{source.randrange(16**64):064x}"

    @staticmethod
    def get_examples() -> t.List[str]:
        return [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "ba7816bf8f01cfe414134e77ca982da31a7b0e4a9e5a7a3a2a2a2a2a2a2a2a2a",
        ]
