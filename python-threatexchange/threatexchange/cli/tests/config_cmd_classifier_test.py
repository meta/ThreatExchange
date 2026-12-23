# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
from pathlib import Path

import pytest

from threatexchange.classifier.hma import HMAClassifier
from threatexchange.classifier.openai_moderation import OpenAIModerationClassifier
from threatexchange.classifier.text_dummy import DummyTextClassifier
from threatexchange.cli.cli_config import CliState
from threatexchange.cli.main import _get_settings
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.extensions.tests.synthetic_classifier_extension import (
    SyntheticClassifier,
    TX_MANIFEST,
)
from threatexchange.storage.interfaces import IClassifierTypeConfigStore

_EXTENSION = SyntheticClassifier.__module__
_NAME = SyntheticClassifier.get_name()
_EDIT = ("config", "classifier", "edit")


@pytest.fixture
def registered_classifier(tmp_path: Path) -> bytes:
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"extensions": [_EXTENSION]}, indent=4) + "\n")
    return config.read_bytes()


def test_classifier_ratio_persists_and_is_used_for_eligibility(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path, registered_classifier: bytes
) -> None:
    state = CliState([], tmp_path)

    def reload_settings() -> IClassifierTypeConfigStore:
        settings, _ = _get_settings(state.get_persistent_config(), tmp_path)
        return settings.classifiers

    store = reload_settings()
    assert store.get_classifier_type_configs()[_NAME].enabled_ratio == 0.0
    assert store.get_enabled_classifier_types(seed=3) == {}
    assert not state.core_iface_configs_file.exists()

    for args, ratio, expected in (
        (("--enable",), 1.0, (True, True)),
        (("--enabled-ratio", "0.5"), 0.5, (False, True)),
        (("--disable",), 0.0, (False, False)),
    ):
        te_cli.cli_call(*_EDIT, _NAME, *args)
        assert json.loads(state.core_iface_configs_file.read_text()) == {
            "classifiers": {_NAME: ratio}
        }
        assert state.config_file.read_bytes() == registered_classifier
        store = reload_settings()
        config = store.get_classifier_type_configs()[_NAME]
        assert config.classifier_type is SyntheticClassifier
        assert config.enabled_ratio == ratio
        for seed, eligible in zip((0, 3), expected):
            classifiers = {_NAME: SyntheticClassifier} if eligible else {}
            assert store.get_enabled_classifier_types(seed) == classifiers
            assert store.get_enabled_classifier_types(seed) == classifiers


@pytest.mark.parametrize(
    "values",
    [
        (),
        ("--enable", "--disable"),
        ("--enabled-ratio", "0.5", "--enable"),
        ("--disable", "--enabled-ratio", "0.5"),
        ("--enabled-ratio", "not-a-ratio"),
        ("--enabled-ratio",),
        ("0.5",),
    ],
)
def test_edit_requires_exactly_one_ratio_or_shortcut(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    registered_classifier: bytes,
    values: tuple[str, ...],
) -> None:
    te_cli.assert_cli_usage_error((*_EDIT, _NAME, *values))
    assert not (tmp_path / "core_iface_configs.json").exists()
    assert (tmp_path / "config.json").read_bytes() == registered_classifier


@pytest.mark.parametrize("ratio", ["-0.01", "1.01", "nan", "inf"])
def test_invalid_ratio_does_not_write(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    registered_classifier: bytes,
    ratio: str,
) -> None:
    te_cli.assert_cli_usage_error(
        (*_EDIT, _NAME, "--enabled-ratio", ratio), "enabled ratio"
    )
    assert not (tmp_path / "core_iface_configs.json").exists()
    assert (tmp_path / "config.json").read_bytes() == registered_classifier


def test_classifier_not_registered_with_cli(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path
) -> None:
    te_cli.assert_cli_usage_error(
        (*_EDIT, _NAME, "--enable"), "Unknown classifier name"
    )
    assert not (tmp_path / "core_iface_configs.json").exists()


def test_duplicate_name_errors_only_in_classifier_config(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    registered_classifier: bytes,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class DuplicateClassifier(SyntheticClassifier):
        @classmethod
        def get_name(cls) -> str:
            return _NAME

    monkeypatch.setattr(
        TX_MANIFEST, "classifiers", (SyntheticClassifier, DuplicateClassifier)
    )
    te_cli.assert_cli_usage_error(
        (*_EDIT, _NAME, "--enable"), "Duplicate classifier name"
    )
    assert not (tmp_path / "core_iface_configs.json").exists()
    assert (tmp_path / "config.json").read_bytes() == registered_classifier
    assert "raw_text " in te_cli.cli_call("config", "signal", "list")


def test_invalid_saved_ratio_is_not_overwritten(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path, registered_classifier: bytes
) -> None:
    classifier_config = tmp_path / "core_iface_configs.json"
    original = json.dumps({"classifiers": {_NAME: True}})
    classifier_config.write_text(original)
    te_cli.assert_cli_usage_error((*_EDIT, _NAME, "--enable"), "Invalid enabled ratio")
    assert classifier_config.read_text() == original
    assert (tmp_path / "config.json").read_bytes() == registered_classifier


_BUILT_IN = {DummyTextClassifier, HMAClassifier, OpenAIModerationClassifier}


def test_built_in_classifiers_registered_and_off(tmp_path: Path) -> None:
    settings, _ = _get_settings(
        CliState([], tmp_path).get_persistent_config(), tmp_path
    )
    configs = settings.classifiers.get_classifier_type_configs()
    assert {c.classifier_type for c in configs.values()} == _BUILT_IN
    assert all(c.enabled_ratio == 0.0 for c in configs.values())
    assert settings.classifiers.get_enabled_classifier_types(seed=0) == {}


def _list_rows(te_cli: ThreatExchangeCLIE2eHelper, *args: str) -> dict[str, list[str]]:
    lines = te_cli.cli_call("config", "classifier", *args).strip().splitlines()
    assert lines[0].split() == ["NAME", "ENABLED_RATIO", "CONTENT_TYPES", "SOURCE"]
    return {line.split()[0]: line.split()[1:] for line in lines[1:]}


def test_list_shows_defaults_overrides_and_sources(
    te_cli: ThreatExchangeCLIE2eHelper, registered_classifier: bytes
) -> None:
    dummy = DummyTextClassifier.get_name()
    openai = OpenAIModerationClassifier.get_name()
    expected = {
        dummy: ["0.0", "(default)", "text", "built-in"],
        "hma": ["0.0", "(default)", "photo,video", "built-in"],
        openai: ["0.0", "(default)", "text,photo", "built-in"],
        _NAME: ["0.0", "(default)", "text", _EXTENSION],
    }
    assert _list_rows(te_cli, "list") == expected
    # With no subcommand, `config classifier` lists too.
    assert _list_rows(te_cli) == expected

    te_cli.cli_call(*_EDIT, dummy, "--enable")
    te_cli.cli_call(*_EDIT, _NAME, "--disable")
    expected[dummy][:2] = ["1.0", "(configured)"]
    expected[_NAME][:2] = ["0.0", "(configured)"]
    assert _list_rows(te_cli, "list") == expected


def test_list_reports_invalid_saved_ratio(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path
) -> None:
    name = DummyTextClassifier.get_name()
    (tmp_path / "core_iface_configs.json").write_text(
        json.dumps({"classifiers": {name: 2}})
    )
    te_cli.assert_cli_usage_error(
        ("config", "classifier", "list"), "Invalid enabled ratio"
    )
