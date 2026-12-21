# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

import pytest

pytest.importorskip("tlsh")

from threatexchange.extensions.tlsh.text_tlsh import TextTLSHSignal
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashCompareCase,
    THashValidateCase,
)

LONG_TEXT = (
    "A minimum string length must be 256 bytes! "
    "That's so much text this means it's not super "
    "useful for finding short text!"
)
LONG_TEXT_HASH = (
    "T1DFB092A1724AC2C0D3CA48452291EA04A5B75EB903A6E7577A54118FFA8148E98F9426"
)


class TestTextTLSHSignal(SignalTypeAutoTest):
    TYPE = TextTLSHSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        h = LONG_TEXT_HASH
        hex_part = h[2:]
        spaced = "T1" + " ".join(hex_part[i : i + 2] for i in range(0, 70, 2))
        return [
            h,
            (f" {h} ", h),  # Stripped
            ("T1" + hex_part.lower(), h),  # Uppercased
            (spaced, h),  # Whitespace between bytes
            ("", ValueError),
            ("T1", ValueError),
            (hex_part, ValueError),  # No version prefix
            ("t1" + hex_part, ValueError),
            ("T2" + hex_part, ValueError),
            ("TNULL", ValueError),
            (h[:-2], ValueError),
            (h + "00", ValueError),
            (h[:-1], ValueError),  # Odd number of hex digits
            ("T1" + "G" * 70, ValueError),
            ("T1A A" + hex_part[2:], ValueError),  # Whitespace inside a byte
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        a = TextTLSHSignal.get_examples()[0]
        return [(a, a, True, 0), (a, LONG_TEXT_HASH, False)]

    def get_hashes_from_str_cases(self) -> t.Iterable[t.Tuple[str, str]]:
        return [(LONG_TEXT, LONG_TEXT_HASH), ("too short", "")]

    def test_hash_from_str(self):
        # The base test hashes a string too short for TLSH, so only run the cases
        for s, expected in self.get_hashes_from_str_cases():
            assert TextTLSHSignal.hash_from_str(s) == expected, f"Case: {s}"


def test_as_bytes():
    signal = TextTLSHSignal.fromStr(LONG_TEXT_HASH)
    assert signal.as_bytes == bytes.fromhex(LONG_TEXT_HASH[2:])
    assert signal == TextTLSHSignal(bytes.fromhex(LONG_TEXT_HASH[2:]))
    with pytest.raises(ValueError):
        TextTLSHSignal(b"\0" * 34)
