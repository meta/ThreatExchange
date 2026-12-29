# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
from unittest.mock import patch

import pytest

from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import ISignalTypeConfigStore, SignalTypeConfig

SIGNALS = [str(i) for i in range(1000)]


class FakeStore(ISignalTypeConfigStore):
    def __init__(self, ratios: t.Mapping[t.Type[SignalType], float]) -> None:
        self.configs = {s.get_name(): SignalTypeConfig(r, s) for s, r in ratios.items()}

    def get_signal_type_configs(self) -> t.Mapping[str, SignalTypeConfig]:
        return self.configs

    def _create_or_update_signal_type_override(
        self, signal_type: str, enabled_ratio: float
    ) -> None:
        self.configs[signal_type].enabled_ratio = enabled_ratio


@pytest.mark.parametrize(
    ("ratio", "enabled"), [(0.0, False), (0.01, True), (0.5, True), (1.0, True)]
)
def test_enabled(ratio: float, enabled: bool) -> None:
    assert SignalTypeConfig(ratio, VideoMD5Signal).enabled is enabled


def test_enabled_for_signal() -> None:
    def used(ratio: float, s: t.Type[SignalType] = VideoMD5Signal) -> t.List[str]:
        config = SignalTypeConfig(ratio, s)
        return [signal for signal in SIGNALS if config.enabled_for_signal(signal)]

    assert used(0.0) == []
    assert used(1.0) == SIGNALS
    assert 400 < len(used(0.5)) < 600
    assert used(0.5) == used(0.5)
    # Raising the ratio only adds signals
    assert set(used(0.2)) < set(used(0.5))
    # Each signal type has its own draw
    assert used(0.5) != used(0.5, VideoSHA256Signal)


def test_fully_enabled_skips_the_draw() -> None:
    with patch("threatexchange.storage.interfaces.Random") as rand:
        assert SignalTypeConfig(1.0, VideoMD5Signal).enabled_for_signal("a")
    rand.assert_not_called()


def test_enabled_signal_types() -> None:
    store = FakeStore({VideoMD5Signal: 1.0, VideoSHA256Signal: 1.0})
    store.create_or_update_signal_type_override("video_md5", 0.0)
    store.create_or_update_signal_type_override("video_sha256", 0.01)
    expected = {"video_sha256": VideoSHA256Signal}
    assert store.get_enabled_signal_types() == expected
    assert store.get_enabled_signal_types_for_content_type(VideoContent) == expected
