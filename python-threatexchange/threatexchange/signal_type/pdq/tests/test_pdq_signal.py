# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import typing as t

import pytest

from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.pdq.pdq_utils import (
    PDQ_CONFIDENT_MATCH_THRESHOLD,
    simple_distance,
)
from threatexchange.signal_type.signal_base import SimilarityLevel
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashCompareCase,
    THashValidateCase,
)

TEST_FILE = pathlib.Path(__file__).parents[4] / "data" / "sample-b.jpg"

ORIGINAL = PdqSignal.get_examples()[0]


class TestPdqSignal(SignalTypeAutoTest):
    TYPE = PdqSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        return [
            ORIGINAL,
            (f" {ORIGINAL.upper()} ", ORIGINAL),  # Normalized to stripped lowercase
            ("", ValueError),
            ("a" * 63, ValueError),
            ("a" * 65, ValueError),
            ("g" * 64, ValueError),
            ("0 0" + "aa" * 31, ValueError),  # Whitespace inside a byte
            ("aa" * 31, ValueError),
            ("aa" * 33, ValueError),
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        examples = PdqSignal.get_examples()
        return [
            (ORIGINAL, ORIGINAL, True, 0),
            (ORIGINAL, examples[1], True, 2),
            (ORIGINAL, examples[6], True, 12),
            (ORIGINAL, examples[12], False, 146),
            (ORIGINAL, PdqSignal.get_similar_signal(ORIGINAL, distance=31), True, 31),
            (ORIGINAL, PdqSignal.get_similar_signal(ORIGINAL, distance=32), False, 32),
        ]

    def get_hash_from_file_cases(self) -> t.Iterable[t.Tuple[pathlib.Path, str]]:
        return [(TEST_FILE, ORIGINAL)]


@pytest.mark.parametrize(
    ("similarity", "expected_distance"),
    [
        (SimilarityLevel.NEAR_DUPLICATE, 3),
        (SimilarityLevel.CLOSE, 8),
        (SimilarityLevel.MAX_DEFAULT_MATCH_DIST, PDQ_CONFIDENT_MATCH_THRESHOLD),
        (
            SimilarityLevel.MIN_DEFAULT_NONMATCHING_DIST,
            PDQ_CONFIDENT_MATCH_THRESHOLD + 1,
        ),
        (SimilarityLevel.FAR, 90),
    ],
)
def test_similarity_levels(similarity: SimilarityLevel, expected_distance: int) -> None:
    similar = PdqSignal.get_similar_signal(ORIGINAL, similarity=similarity)
    assert PdqSignal.validate_signal_str(similar) == similar
    assert simple_distance(ORIGINAL, similar) == expected_distance


def test_default_is_close() -> None:
    similar = PdqSignal.get_similar_signal(ORIGINAL)
    assert simple_distance(ORIGINAL, similar) == 8


def test_default_match_threshold_boundary() -> None:
    max_match = PdqSignal.get_similar_signal(
        ORIGINAL, similarity=SimilarityLevel.MAX_DEFAULT_MATCH_DIST
    )
    min_nonmatch = PdqSignal.get_similar_signal(
        ORIGINAL, similarity=SimilarityLevel.MIN_DEFAULT_NONMATCHING_DIST
    )
    assert PdqSignal.compare_hash(ORIGINAL, max_match).match
    assert not PdqSignal.compare_hash(ORIGINAL, min_nonmatch).match


@pytest.mark.parametrize("distance", [0, 1, 50, 256])
def test_distance_overrides_similarity(distance: int) -> None:
    similar = PdqSignal.get_similar_signal(
        ORIGINAL, similarity=SimilarityLevel.FAR, distance=distance
    )
    assert simple_distance(ORIGINAL, similar) == distance


@pytest.mark.parametrize("distance", [-1, 257])
def test_invalid_distance(distance: int) -> None:
    with pytest.raises(ValueError):
        PdqSignal.get_similar_signal(ORIGINAL, distance=distance)


def test_invalid_signal() -> None:
    with pytest.raises(ValueError):
        PdqSignal.get_similar_signal("not a pdq hash")
