# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Tests for the default SignalType.get_random_signal(), which samples examples.

SignalTypeAutoTest checks get_random_signal() for each signal type.
"""

import random

import pytest

from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.trend_query import TrendQuerySignal


class _SampleOnlySignal(TrendQuerySignal):
    @staticmethod
    def get_examples() -> list[str]:
        return [
            '{"and": [{"or": ["apple"]}], "not": []}',
            '{"and": [{"or": ["pear"]}], "not": []}',
            '{"and": [{"or": ["plum"]}], "not": []}',
        ]


def test_sampled_signal_with_rng() -> None:
    signal_type: type[SignalType] = _SampleOnlySignal
    global_state = random.getstate()
    rng = random.Random(0)
    reference = random.Random(0)
    examples = signal_type.get_examples()
    assert [signal_type.get_random_signal(rng=rng) for _ in range(8)] == [
        reference.choice(examples) for _ in range(8)
    ]
    assert rng.getstate() == reference.getstate()
    assert random.getstate() == global_state


def test_sampled_signal_default_rng() -> None:
    global_state = random.getstate()
    try:
        random.seed(0)
        reference = random.Random(0)
        signal_type = _SampleOnlySignal
        examples = signal_type.get_examples()
        for _ in range(8):
            assert signal_type.get_random_signal() == reference.choice(examples)
            assert signal_type.get_random_signal(None) == reference.choice(examples)
        assert random.getstate() == reference.getstate()
    finally:
        random.setstate(global_state)


def test_sampled_signal_without_examples() -> None:
    class EmptySignal(TrendQuerySignal):
        @staticmethod
        def get_examples() -> list[str]:
            return []

    rng = random.Random(0)
    rng_state = rng.getstate()
    with pytest.raises(ValueError, match="EmptySignal has no example signals"):
        EmptySignal.get_random_signal(rng)
    assert rng.getstate() == rng_state
