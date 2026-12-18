# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
from pathlib import Path

import pytest

from threatexchange.cli.storage.core_iface_configs import CoreIfaceConfigs
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.text import TextContent
from threatexchange.extensions.tests.synthetic_classifier_extension import (
    SyntheticClassifier,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal

_CLASSIFIER = SyntheticClassifier.get_name()


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "core_iface_configs.json"


def _store(path: Path, *, with_md5: bool = True) -> CoreIfaceConfigs:
    return CoreIfaceConfigs(
        path,
        signal_types=[PdqSignal, VideoMD5Signal] if with_md5 else [PdqSignal],
        content_types=[PhotoContent, TextContent],
        classifier_types=[SyntheticClassifier],
    )


def test_defaults_without_file(path: Path) -> None:
    store = _store(path)
    signals = store.get_signal_type_configs()
    assert {n: (c.enabled_ratio, c.signal_type) for n, c in signals.items()} == {
        PdqSignal.get_name(): (1.0, PdqSignal),
        VideoMD5Signal.get_name(): (1.0, VideoMD5Signal),
    }
    content = store.get_content_type_configs()
    assert {n: (c.enabled, c.content_type) for n, c in content.items()} == {
        PhotoContent.get_name(): (True, PhotoContent),
        TextContent.get_name(): (True, TextContent),
    }
    classifiers = store.get_classifier_type_configs()
    assert classifiers[_CLASSIFIER].enabled_ratio == 0.0
    assert store.get_enabled_classifier_types(seed=0) == {}
    assert not path.exists()


def test_overrides_round_trip(path: Path) -> None:
    store = _store(path)
    store.create_or_update_signal_type_override(PdqSignal.get_name(), 0.25)
    store.set_classifier_enabled_ratio(_CLASSIFIER, 0.5)

    assert json.loads(path.read_text()) == {
        "classifiers": {_CLASSIFIER: 0.5},
        "signal_types": {PdqSignal.get_name(): 0.25},
    }
    reloaded = _store(path)
    signals = reloaded.get_signal_type_configs()
    assert signals[PdqSignal.get_name()].enabled_ratio == 0.25
    assert signals[VideoMD5Signal.get_name()].enabled_ratio == 1.0
    assert reloaded.get_classifier_type_configs()[_CLASSIFIER].enabled_ratio == 0.5


def test_reads_content_type_overrides(path: Path) -> None:
    path.write_text(json.dumps({"content_types": {TextContent.get_name(): False}}))
    content = _store(path).get_content_type_configs()
    assert content[TextContent.get_name()].enabled is False
    assert content[PhotoContent.get_name()].enabled is True


def test_set_content_type_enabled_not_supported(path: Path) -> None:
    with pytest.raises(NotImplementedError):
        _store(path).set_content_type_enabled(TextContent.get_name(), False)
    assert not path.exists()


def test_uninstalled_overrides_kept_but_not_returned(path: Path) -> None:
    md5 = VideoMD5Signal.get_name()
    _store(path).create_or_update_signal_type_override(md5, 0.0)

    without_md5 = _store(path, with_md5=False)
    assert md5 not in without_md5.get_signal_type_configs()
    without_md5.create_or_update_signal_type_override(PdqSignal.get_name(), 0.5)

    assert json.loads(path.read_text())["signal_types"] == {
        md5: 0.0,
        PdqSignal.get_name(): 0.5,
    }
    assert _store(path).get_signal_type_configs()[md5].enabled_ratio == 0.0


def test_unknown_top_level_keys_preserved(path: Path) -> None:
    path.write_text(json.dumps({"future": {"x": [1]}}))
    _store(path).set_classifier_enabled_ratio(_CLASSIFIER, 1.0)
    assert json.loads(path.read_text())["future"] == {"x": [1]}


def test_unknown_names_rejected(path: Path) -> None:
    store = _store(path)
    with pytest.raises(ValueError, match="Unknown signal type"):
        store.create_or_update_signal_type_override("nope", 1.0)
    with pytest.raises(ValueError, match="Unknown classifier name"):
        store.set_classifier_enabled_ratio("nope", 1.0)
    assert not path.exists()


@pytest.mark.parametrize("ratio", [-0.1, 1.1])
def test_invalid_ratio_rejected_on_write(path: Path, ratio: float) -> None:
    store = _store(path)
    with pytest.raises(ValueError):
        store.create_or_update_signal_type_override(PdqSignal.get_name(), ratio)
    with pytest.raises(ValueError):
        store.set_classifier_enabled_ratio(_CLASSIFIER, ratio)
    assert not path.exists()


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        ("{not json", "Invalid JSON"),
        ("[]", "Expected a JSON object in"),
        ('{"signal_types": []}', "Expected a JSON object for 'signal_types'"),
        ('{"signal_types": {"pdq": 2}}', "Invalid enabled ratio for 'pdq'"),
        ('{"signal_types": {"pdq": true}}', "Invalid enabled ratio for 'pdq'"),
        ('{"signal_types": {"pdq": NaN}}', "Invalid enabled ratio for 'pdq'"),
    ],
)
def test_invalid_file_errors_and_is_not_overwritten(
    path: Path, contents: str, message: str
) -> None:
    path.write_text(contents)
    store = _store(path)
    with pytest.raises(ValueError, match=message):
        store.get_signal_type_configs()
    with pytest.raises(ValueError, match=message):
        store.create_or_update_signal_type_override(PdqSignal.get_name(), 0.5)
    assert path.read_text() == contents


def test_invalid_section_only_breaks_its_own_type(path: Path) -> None:
    contents = json.dumps(
        {"classifiers": {_CLASSIFIER: True}, "content_types": {"photo": 1}}
    )
    path.write_text(contents)
    store = _store(path)
    with pytest.raises(ValueError, match=f"Invalid enabled ratio for '{_CLASSIFIER}'"):
        store.get_classifier_type_configs()
    with pytest.raises(ValueError, match="Invalid enabled value for 'photo'"):
        store.get_content_type_configs()
    assert store.get_signal_type_configs()[PdqSignal.get_name()].enabled_ratio == 1.0
    with pytest.raises(ValueError, match="Invalid enabled ratio"):
        store.set_classifier_enabled_ratio(_CLASSIFIER, 1.0)
    assert path.read_text() == contents


class _OnByDefaultClassifier(SyntheticClassifier):
    @classmethod
    def get_name(cls) -> str:
        return "on_by_default"

    @classmethod
    def get_default_enabled_ratio(cls) -> float:
        return 1.0


def _store_with_default_on(path: Path) -> CoreIfaceConfigs:
    return CoreIfaceConfigs(
        path, classifier_types=[SyntheticClassifier, _OnByDefaultClassifier]
    )


def test_unconfigured_classifier_uses_its_default_ratio(path: Path) -> None:
    store = _store_with_default_on(path)
    configs = store.get_classifier_type_configs()
    assert configs[_CLASSIFIER].enabled_ratio == 0.0
    assert configs["on_by_default"].enabled_ratio == 1.0
    assert store.get_enabled_classifier_types(seed=0) == {
        "on_by_default": _OnByDefaultClassifier
    }
    assert store.get_configured_classifier_names() == set()
    assert not path.exists()


def test_configured_ratio_overrides_default(path: Path) -> None:
    store = _store_with_default_on(path)
    store.set_classifier_enabled_ratio("on_by_default", 0.0)
    store.set_classifier_enabled_ratio(_CLASSIFIER, 0.0)
    reloaded = _store_with_default_on(path)
    configs = reloaded.get_classifier_type_configs()
    assert configs["on_by_default"].enabled_ratio == 0.0
    assert reloaded.get_enabled_classifier_types(seed=0) == {}
    # A ratio equal to the default still counts as configured.
    assert reloaded.get_configured_classifier_names() == {
        "on_by_default",
        _CLASSIFIER,
    }


def test_configured_names_skip_uninstalled(path: Path) -> None:
    path.write_text(json.dumps({"classifiers": {"gone": 1.0, _CLASSIFIER: 0.5}}))
    assert _store(path).get_configured_classifier_names() == {_CLASSIFIER}


def test_invalid_default_ratio_errors(path: Path) -> None:
    class BadDefault(SyntheticClassifier):
        @classmethod
        def get_default_enabled_ratio(cls) -> float:
            return 2.0

    with pytest.raises(ValueError, match="between 0.0 and 1.0"):
        CoreIfaceConfigs(
            path, classifier_types=[BadDefault]
        ).get_classifier_type_configs()
