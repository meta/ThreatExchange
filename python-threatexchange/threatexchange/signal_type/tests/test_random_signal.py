# Copyright (c) Meta Platforms, Inc. and affiliates.

import random
import re

import pytest

from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.sha256 import VideoSHA256Signal


@pytest.mark.parametrize(
    "signal_type,width",
    [(PdqSignal, 64), (VideoMD5Signal, 32), (VideoSHA256Signal, 64)],
)
def test_random_signal_with_rng(
    signal_type: type[PdqSignal | VideoMD5Signal | VideoSHA256Signal], width: int
) -> None:
    global_state = random.getstate()
    try:
        rng = random.Random(0)
        initial_state = rng.getstate()
        first = [signal_type.get_random_signal(rng=rng) for _ in range(8)]
        assert rng.getstate() != initial_state

        replay = random.Random(0)
        other = random.Random(1)
        assert first == [signal_type.get_random_signal(replay) for _ in first]
        assert first != [signal_type.get_random_signal(other) for _ in first]
        assert len(set(first)) > 1
        for signal in first:
            assert re.fullmatch(rf"[0-9a-f]{{{width}}}", signal)
            assert signal_type.validate_signal_str(signal) == signal
        assert random.getstate() == global_state
    finally:
        random.setstate(global_state)


@pytest.mark.parametrize(
    "signal_type,width",
    [(PdqSignal, 64), (VideoMD5Signal, 32), (VideoSHA256Signal, 64)],
)
def test_random_signal_default_rng(
    signal_type: type[PdqSignal | VideoMD5Signal | VideoSHA256Signal], width: int
) -> None:
    global_state = random.getstate()
    try:
        random.seed(0)
        reference = random.Random(0)
        # Interleave the two default forms: both must advance the same stream.
        for _ in range(8):
            assert signal_type.get_random_signal() == (
                f"{reference.randrange(16**width):0{width}x}"
            )
            assert signal_type.get_random_signal(rng=None) == (
                f"{reference.randrange(16**width):0{width}x}"
            )
        assert random.getstate() == reference.getstate()
    finally:
        random.setstate(global_state)
