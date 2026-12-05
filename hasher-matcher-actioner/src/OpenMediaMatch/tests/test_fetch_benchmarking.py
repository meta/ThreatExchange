# Copyright (c) Meta Platforms, Inc. and affiliates.

import random

import pytest

from OpenMediaMatch.utils.fetch_benchmarking import (
    InfiniteRandomExchange,
    InfiniteRandomExchangeCollabConfig,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.trend_query import TrendQuerySignal


def test_fetch_uses_only_available_builtin_synthetic_generators(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class CustomSignal(TrendQuerySignal):
        @classmethod
        def get_random_signal(cls, rng: random.Random | None = None) -> str:
            return cls.get_examples()[0]

    # Older supported pytx releases lack this generator on RawTextSignal.
    monkeypatch.setattr(RawTextSignal, "get_random_signal", None, raising=False)
    exchange = InfiniteRandomExchange(
        InfiniteRandomExchangeCollabConfig(
            name="synthetic",
            api=InfiniteRandomExchange.get_name(),
            enabled=True,
            new_items_per_fetch_iter=4,
            total_item_limit=4,
        )
    )

    (delta,) = exchange.fetch_iter(
        [TrendQuerySignal, RawTextSignal, CustomSignal, VideoMD5Signal], None
    )
    assert set(delta.updates) == set(range(4))
    for row in delta.updates.values():
        assert row is not None
        signal_type, value = row
        assert signal_type == VideoMD5Signal.get_name()
        assert len(value) == 32
        assert VideoMD5Signal.validate_signal_str(value) == value
