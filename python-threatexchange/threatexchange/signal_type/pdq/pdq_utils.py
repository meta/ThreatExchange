#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

# numpy is imported on first use, see signal.py
if t.TYPE_CHECKING:
    import numpy as np

BITS_IN_PDQ = 256
PDQ_HEX_STR_LEN = int(BITS_IN_PDQ / 4)
# Hashes of distance less than or equal to this threshold are considered a 'match'
PDQ_CONFIDENT_MATCH_THRESHOLD = 31


def simple_distance_binary(bin_a: str, bin_b: str) -> int:
    """
    Returns the hamming distance of two binary strings.
    """
    assert len(bin_a) == BITS_IN_PDQ
    assert len(bin_b) == BITS_IN_PDQ
    return sum(bin_a[i] != bin_b[i] for i in range(BITS_IN_PDQ))


def simple_distance(hex_a: str, hex_b: str) -> int:
    """
    Returns the binary hamming distance of two hexadecimal strings.
    """
    return simple_distance_binary(hex_to_binary_str(hex_a), hex_to_binary_str(hex_b))


def hex_to_binary_str(pdq_hex: str) -> str:
    """
    Convert a hexadecimal string to a binary string. Requires input string to be length PDQ_HEX_STR_LEN.
    """
    assert len(pdq_hex) == PDQ_HEX_STR_LEN
    # padding to 4 bindigits each hexdigit
    result = "".join(bin(int(c, 16))[2:].zfill(4) for c in pdq_hex)
    assert len(result) == BITS_IN_PDQ
    return result


def binary_str_to_hex(pdq_binary: str) -> str:
    """
    Convert a binary string to a hexadecimal string. Requires input string to be length BITS_IN_PDQ.
    """
    assert len(pdq_binary) == BITS_IN_PDQ
    # [2:] ignores the 0x at the begining of the hex_str
    result = hex(int(pdq_binary, 2))[2:].zfill(PDQ_HEX_STR_LEN)
    assert len(result) == PDQ_HEX_STR_LEN
    return result


def pdq_match(pdq_hex_a: str, pdq_hex_b: str, threshold: int) -> bool:
    """
    Returns true if hamming distance of two hex strings are within (<=) the given threshold.
    """
    distance = simple_distance(pdq_hex_a, pdq_hex_b)
    return distance <= threshold


def convert_pdq_strings_to_ndarray(pdq_strings: t.Iterable[str]) -> "np.ndarray":
    """
    Convert multiple PDQ hash strings to a numpy array.
    """
    import numpy as np

    binary_arrays = []
    for pdq_str in pdq_strings:
        if len(pdq_str) != PDQ_HEX_STR_LEN:
            raise ValueError("PDQ hash string must be 64 hex characters long")
        hash_bytes = bytes.fromhex(pdq_str)
        binary_array = np.unpackbits(np.frombuffer(hash_bytes, dtype=np.uint8))
        binary_arrays.append(binary_array)

    return np.array(binary_arrays, dtype=np.uint8)


def pdq_with_hamming_distance(
    pdq_hex: str, distance: int, rng: "np.random.Generator | None" = None
) -> str:
    """
    Returns a random PDQ hex string exactly `distance` bits away from pdq_hex.

    Flips `distance` distinct, randomly chosen bits of the input hash. Based on
    the generators in benchmarks/benchmark_pdq_faiss_matchers.py.
    """
    if len(pdq_hex) != PDQ_HEX_STR_LEN:
        raise ValueError("PDQ hash string must be 64 hex characters long")
    if not 0 <= distance <= BITS_IN_PDQ:
        raise ValueError(f"distance must be between 0 and {BITS_IN_PDQ}")
    import numpy as np

    if rng is None:
        rng = np.random.default_rng()
    # A bitmask with exactly `distance` ones in random positions
    bitmask = np.zeros(BITS_IN_PDQ, dtype=np.uint8)
    bitmask[:distance] = 1
    mask = np.packbits(rng.permutation(bitmask))
    original = np.frombuffer(bytes.fromhex(pdq_hex), dtype=np.uint8)
    return np.bitwise_xor(original, mask).tobytes().hex()
