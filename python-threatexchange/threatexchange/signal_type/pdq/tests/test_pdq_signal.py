# Copyright (c) Meta Platforms, Inc. and affiliates.

import pytest

from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.pdq.pdq_utils import (
    PDQ_CONFIDENT_MATCH_THRESHOLD,
    simple_distance,
)
from threatexchange.signal_type.signal_base import SimilarityLevel


@pytest.mark.parametrize(
    "text",
    ["", "a" * 63, "a" * 65, "g" * 64, "0 0" + "aa" * 31, "aa" * 31, "aa" * 33],
)
def test_fromstr_rejects_invalid_hex_or_length(text: str) -> None:
    with pytest.raises(ValueError):
        PdqSignal.fromStr(text)


ORIGINAL = PdqSignal.get_examples()[0]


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
