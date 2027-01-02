#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the MD5 signal types.
"""

from array import array
from dataclasses import dataclass
import hashlib
import logging
import pathlib
import typing as t
import random
import string

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.video import VideoContent
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)
from threatexchange.signal_type import index, signal_base


@dataclass(frozen=True, slots=True, eq=True)
class VideoMD5Signal(
    signal_base.SignalType2,
    signal_base.SimpleSignalType,
    signal_base.BytesHasher,
    HasFbThreatExchangeIndicatorType,
):
    """
    Simple signal type for Video MD5s.

    Videos are quite expensive to process due to their large size. A simple
    matching algorithm is to just match against the file MD5, since
    transcoding is expensive enough that many platforms don't bother doing it.

    Even a single pixel changes will generate a new MD5 - consider formats
    that are capable of some notion of similarity, such as TMK+PDQF.
    """

    INDICATOR_TYPE: t.ClassVar[t.Dict[str, t.Optional[str]]] = {
        "HASH_VIDEO_MD5": None,
        "HASH_MD5": "media_type_video",
    }

    as_bytes: bytes

    def __post_init__(self) -> None:
        if len(self.as_bytes) != hashlib.md5().digest_size:
            raise ValueError("MD5 hash must be 16 bytes")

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
        return [VideoContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[signal_base.TrivialSignalTypeIndex]:
        return signal_base.TrivialSignalTypeIndex

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        """MD5 hash contains 32 hexidecimal characters."""
        return str(cls.fromStr(signal_str))

    @classmethod
    def hash_from_file(cls, path: pathlib.Path) -> str:
        file_hash = hashlib.md5()
        blocksize = 8192
        with open(path, "rb") as f:
            chunk = f.read(blocksize)
            while chunk:
                file_hash.update(chunk)
                chunk = f.read(blocksize)
        return file_hash.hexdigest()

    @classmethod
    def hash_from_bytes(cls, bytes_: bytes) -> str:
        bytes_hash = hashlib.md5()
        bytes_hash.update(bytes_)
        return bytes_hash.hexdigest()

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        source = rng if rng is not None else random
        return f"{source.randrange(16**32):032x}"

    @staticmethod
    def get_examples() -> t.List[str]:
        return ["cab08b36195edb1a1231d2d09fa450e0", "d41d8cd98f00b204e9800998ecf8427e"]


class VideoMD5Index(index.SignalTypeIndex[int]):
    """
    Hash table in flat arrays, which avoids several Python objects per MD5.

    MD5s are already evenly distributed, so their first 8 bytes pick the bucket.
    Entries are grouped by bucket: bucket b is _starts[b] to _starts[b + 1].

    Adding regroups everything, so prefer one add_all() to many add().

    Not the default index for VideoMD5Signal, because it only stores ints.
    """

    def __init__(self) -> None:
        self._digests = b""  # 16 bytes per entry
        self._entries: "array[int]" = array("q")
        self._starts: "array[int]" = array("q", [0, 0])

    def query(self, query: str) -> t.List[index.IndexMatch[int]]:
        digest = VideoMD5Signal.fromStr(query).as_bytes
        bucket = int.from_bytes(digest[:8], "big") % (len(self._starts) - 1)
        return [
            index.IndexMatch(index.SignalSimilarityInfo(), self._entries[i])
            for i in range(self._starts[bucket], self._starts[bucket + 1])
            if self._digests[i * 16 : i * 16 + 16] == digest
        ]

    def add(self, signal_str: str, entry: int) -> None:
        self.add_all([(signal_str, entry)])

    def add_all(self, entries: t.Iterable[t.Tuple[str, int]]) -> None:
        # Imported here to keep numpy out of CLI startup
        import numpy as np

        digests = bytearray(self._digests)
        values = array("q", self._entries)
        for signal_str, entry in entries:
            try:
                digests += VideoMD5Signal.fromStr(signal_str).as_bytes
            except ValueError:
                # Banks can hold signals fetched before exchanges validated them
                logging.warning("Skipping invalid MD5: %r", signal_str)
                continue
            values.append(entry)

        bucket_count = len(values) // 4 + 1
        first_8_bytes = np.frombuffer(digests, dtype=">u8")[::2]
        buckets = (first_8_bytes % bucket_count).astype(np.int64)
        order = np.argsort(buckets)
        starts = np.searchsorted(buckets[order], np.arange(bucket_count + 1))

        self._digests = np.frombuffer(digests, dtype="V16")[order].tobytes()
        self._entries = array("q", np.frombuffer(values, np.int64)[order].tobytes())
        self._starts = array("q", starts.astype(np.int64).tobytes())
