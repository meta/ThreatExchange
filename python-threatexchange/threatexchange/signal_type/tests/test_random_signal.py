# Copyright (c) Meta Platforms, Inc. and affiliates.

import inspect
import random
import re

import pytest

from threatexchange.cli.main import _DEFAULT_SIGNAL_TYPES
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.signal_base import CanGenerateRandomSignal, SignalType
from threatexchange.signal_type.trend_query import TrendQuerySignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.signal_type.url_md5 import UrlMD5Signal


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
    assert not issubclass(signal_type, CanGenerateRandomSignal)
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


def test_sampling_does_not_implement_the_synthetic_mixin() -> None:
    class SignalFirst(TrendQuerySignal, CanGenerateRandomSignal):
        pass

    class MixinFirst(CanGenerateRandomSignal, TrendQuerySignal):
        pass

    assert not issubclass(TrendQuerySignal, CanGenerateRandomSignal)
    assert inspect.isabstract(SignalFirst)
    assert inspect.isabstract(MixinFirst)


def test_inherited_generator_keeps_legacy_no_arg_calls() -> None:
    class Generator(CanGenerateRandomSignal):
        # Older downstream generators can still override the no-argument API.
        @classmethod
        def get_random_signal(cls) -> str:  # type: ignore[override]
            return "synthetic"

    class DownstreamSignal(TrendQuerySignal, Generator):
        pass

    assert not inspect.isabstract(DownstreamSignal)
    assert issubclass(DownstreamSignal, CanGenerateRandomSignal)
    assert DownstreamSignal.get_random_signal() == "synthetic"


def test_independent_generator_keeps_legacy_no_arg_calls() -> None:
    class LegacyGenerator:
        @classmethod
        def get_random_signal(cls) -> str:
            return "independent synthetic"

    # Model a runtime extension whose generator predates the typed RNG API.
    downstream = type("DownstreamSignal", (TrendQuerySignal, LegacyGenerator), {})
    CanGenerateRandomSignal.register(downstream)
    assert issubclass(downstream, CanGenerateRandomSignal)
    assert downstream.get_random_signal() == "independent synthetic"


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


@pytest.mark.parametrize(
    "signal_type,pattern",
    [
        (URLSignal, r"https://example\.invalid/[0-9a-f]{16}"),
        (UrlMD5Signal, r"[0-9a-f]{32}"),
        (RawTextSignal, r"[a-z]{6}( [a-z]{6}){7}"),
    ],
)
def test_random_signal_for_default_index(
    signal_type: type[URLSignal | UrlMD5Signal | RawTextSignal], pattern: str
) -> None:
    assert signal_type in _DEFAULT_SIGNAL_TYPES
    assert issubclass(signal_type, CanGenerateRandomSignal)

    original_global_state = random.getstate()
    try:
        random.seed(1)
        rng = random.Random(0)
        initial_state = rng.getstate()
        seeded_global_state = random.getstate()
        signals = [signal_type.get_random_signal(rng=rng) for _ in range(8)]
        assert rng.getstate() != initial_state
        assert random.getstate() == seeded_global_state
        assert len(set(signals)) > 1

        replay = random.Random(0)
        random.seed(0)
        for first, second in zip(signals[::2], signals[1::2], strict=True):
            assert signal_type.get_random_signal(replay) == first
            assert signal_type.get_random_signal() == first
            assert signal_type.get_random_signal(replay) == second
            assert signal_type.get_random_signal(rng=None) == second
        assert random.getstate() == replay.getstate() == rng.getstate()
    finally:
        random.setstate(original_global_state)

    signal_index = signal_type.get_index_cls().build(
        (signal, entry) for entry, signal in enumerate(signals)
    )
    for entry, signal in enumerate(signals):
        assert re.fullmatch(pattern, signal)
        assert signal_type.validate_signal_str(signal) == signal
        assert entry in {match.metadata for match in signal_index.query(signal)}
