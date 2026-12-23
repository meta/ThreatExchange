# Copyright (c) Meta Platforms, Inc. and affiliates.

import vpdq
import json
import math
import typing as t
import pathlib
from dataclasses import dataclass

from threatexchange.signal_type.pdq.pdq_utils import PDQ_HEX_STR_LEN

QUALITY = "quality"
HASH = "hash"
TIMESTAMP = "timestamp"
VPDQ_TIMESTAMP_PRECISION = 3
VPDQ_QUALITY_THRESHOLD = 50
VPDQ_DISTANCE_THRESHOLD = 31
VPDQ_QUERY_MATCH_THRESHOLD_PERCENT = 80.0
VPDQ_INDEX_MATCH_THRESHOLD_PERCENT = 0.0


@dataclass
class VPDQMatchResult:
    """Data class for VPDQ match result"""

    query_match_percent: float = 0.0
    compared_match_percent: float = 0.0


@dataclass(frozen=True)
class VpdqCompactFeature:
    """A VPDQ Feature with a subset of fields needed for matching"""

    pdq_hex: str
    quality: int
    timestamp: float

    def assert_valid(self) -> "VpdqCompactFeature":
        """Checks the bounds of all the elements, throws ValueError if invalid"""
        # Anything bytes.fromhex() accepts, as for PdqSignal
        if len(bytes.fromhex(self.pdq_hex)) != PDQ_HEX_STR_LEN // 2:
            raise ValueError("malformed pdq hash")
        if not (0 <= self.quality <= 100):
            raise ValueError("invalid VPDQ quality")
        if not (math.isfinite(self.timestamp) and self.timestamp >= 0):
            raise ValueError("invalid timestamp")
        return self

    @classmethod
    def from_vpdq_feature(cls, feature: vpdq.VpdqFeature) -> "VpdqCompactFeature":
        return cls(feature.hex, feature.quality, feature.timestamp)

    @classmethod
    def from_str(cls, serialized: str) -> "VpdqCompactFeature":
        """
        Convert from a string back to the class - the inverse of __str__

        The hash is parsed as PdqSignal.fromStr() does, and written back as
        lowercase hex, so equal hashes compare equal.
        """
        parts = serialized.split(",")
        try:
            pdq_hex, qual_str, time_str = parts  # Wrong count = ValueError
            pdq_hex = bytes.fromhex(pdq_hex).hex()
            return cls(pdq_hex, int(qual_str), float(time_str)).assert_valid()
        except ValueError:
            raise ValueError(f"invalid {cls.__name__} serialization: {serialized}")

    def __str__(self) -> str:
        # Round to VPDQ_TIMESTAMP_PRECISION decimal places, then use the
        # shortest repr. A format spec like `:.3` would keep 3 significant
        # digits instead, turning 123.456 into 1.23e+02 (read back as 123.0).
        timestamp = float(round(self.timestamp, VPDQ_TIMESTAMP_PRECISION))
        return f"{self.pdq_hex},{self.quality},{timestamp!r}"


def hash_file_compact(
    filepath: str, seconds_per_hash: float = 1.0
) -> t.List[VpdqCompactFeature]:
    """Wrapper around computeHash to instead return compact features"""
    vpdq_hashes = vpdq.computeHash(str(filepath), seconds_per_hash=seconds_per_hash)
    return [VpdqCompactFeature.from_vpdq_feature(f) for f in vpdq_hashes]


def vpdq_to_json(
    vpdq_features: t.List[VpdqCompactFeature], *, indent: t.Optional[int] = None
) -> str:
    """Convert from VPDQ features to json object and return the json object as a str"""
    return json.dumps([str(f.assert_valid()) for f in vpdq_features], indent=indent)


def json_to_vpdq(json_str: str) -> t.List[VpdqCompactFeature]:
    """
    Load a JSON list of VpdqCompactFeature strings, the inverse of vpdq_to_json.

    Raises ValueError on anything else, as callers like fetching only catch that.
    An empty string gives an empty list.
    """
    loaded = json.loads(json_str or "[]")
    if not isinstance(loaded, list) or not all(isinstance(s, str) for s in loaded):
        raise ValueError("VPDQ signal must be a JSON list of strings")
    return [VpdqCompactFeature.from_str(s) for s in loaded]


def dedupe(features: t.List[VpdqCompactFeature]) -> t.List[VpdqCompactFeature]:
    """Filter duplicate hashes in the frame hash list"""
    unique_features = set()
    ret = []
    for h in features:
        if h.pdq_hex not in unique_features:
            ret.append(h)
            unique_features.add(h.pdq_hex)
    return ret


def quality_filter(
    features: t.List[VpdqCompactFeature], quality_tolerance: int
) -> t.List[VpdqCompactFeature]:
    """Filter frames with a PDQ hash at or below quality_tolerance"""
    return [f for f in features if f.quality >= quality_tolerance]


def OLD_json_to_vpdq(json_str: str) -> t.List[vpdq.VpdqFeature]:
    """Load a str as a json object and convert from json object to VPDQ features"""
    if not json_str:
        return []
    features = []
    # VPDQ feature's timestamp is round to 3 decimals
    vpdq_json = json.loads(
        json_str, parse_float=lambda x: round(float(x), VPDQ_TIMESTAMP_PRECISION)
    )
    for frame_number, feature in vpdq_json.items():
        features.append(
            vpdq.VpdqFeature(
                feature[QUALITY], int(frame_number), feature[HASH], feature[TIMESTAMP]
            )
        )
    return features


def OLD_read_file_to_hash(
    input_hash_filename: t.Union[str, pathlib.Path],
) -> t.List[VpdqCompactFeature]:
    """Read hash file and return list of VPDQ features

    Args:
        Input hash file path

    Returns:
        VPDQ features from the hash file"""

    with open(input_hash_filename, "r") as file:
        return OLD_json_to_vpdq(file.read())


def OLD_dump_hash_to_file(
    output_hash_filename: t.Union[str, pathlib.Path],
    vpdq_features: t.List[VpdqCompactFeature],
) -> None:
    """Write list of VPDQ features to output hash file

    Args:
        Output hash file path
        VPDQ features write to the output file"""
    with open(output_hash_filename, "w") as file:
        file.write(vpdq_to_json(vpdq_features))


def prepare_vpdq_feature(
    signal_str: str, quality_tolerance: int
) -> t.List[VpdqCompactFeature]:
    """Decode a serialized vpdq hash, then filter by duplicate hashes and quality."""
    features = json_to_vpdq(signal_str)
    return dedupe(quality_filter(features, quality_tolerance))
