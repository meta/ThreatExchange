# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path
import re

import pytest
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)


@pytest.fixture
def cli(
    te_cli: ThreatExchangeCLIE2eHelper,
) -> ThreatExchangeCLIE2eHelper:
    te_cli.COMMON_CALL_ARGS = ("config", "extensions")
    return te_cli


def test_extension_manipulate(cli: ThreatExchangeCLIE2eHelper) -> None:
    expected = [
        "Signal:",
        "  fake - FakeSignal",
        "Content:",
        "  fake - FakeContent",
        "Content:",
        "  fake - FakeSignalExchange",
    ]
    cli.assert_cli_output(["list"], "")
    cli.assert_cli_output(["add", "threatexchange.cli.tests.fake_extension"], expected)
    cli.assert_cli_output(
        ["list"],
        ["threatexchange.cli.tests.fake_extension"] + ["  " + e for e in expected],
    )
    cli.assert_cli_output(["list", "threatexchange.cli.tests.fake_extension"], expected)
    # Double add ok
    cli.assert_cli_output(["add", "threatexchange.cli.tests.fake_extension"], expected)

    cli.assert_cli_output(["remove", "threatexchange.cli.tests.fake_extension"], "")
    cli.assert_cli_output(["list"], "")

    # Double remove
    cli.assert_cli_usage_error(["remove", "threatexchange.cli.tests.fake_extension"])
    # Add noexist
    cli.assert_cli_usage_error(["list", "threatexchange.cli.tests.noexist"])


@pytest.mark.parametrize(
    "module_name",
    ["threatexchange.cli.tests.noexist", "threatexchange.cli.tests.noexist.child"],
)
def test_add_missing_extension(
    cli: ThreatExchangeCLIE2eHelper, module_name: str
) -> None:
    cli.assert_cli_usage_error(
        ["add", module_name], re.escape(f"No such module '{module_name}'")
    )
    cli.assert_cli_output(["list"], "")


def test_add_extension_with_missing_dependency(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module_name = "pytx_test_extension"
    dependency_name = "pytx_test_extension_codec"
    (tmp_path / f"{module_name}.py").write_text(f"import {dependency_name}\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    config = tmp_path / "config.json"
    cli.assert_cli_output(["list"], "")
    original_config = config.read_bytes()

    cli.assert_cli_usage_error(
        ["add", module_name],
        re.escape(
            f"Could not import extension module '{module_name}': "
            f"No module named '{dependency_name}'"
        ),
    )
    assert config.read_bytes() == original_config


def test_extensions_in_other_cmds(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.cli_call("add", "threatexchange.cli.tests.fake_extension")
    cli.assert_cli_output(
        ["tx", "hash", "--signal-type=fake", "fake", "--", "lolol"], "fake fake"
    )
    cli.assert_cli_output(
        ["tx", "hash", "--signal-type=fake", "fake", "--", "lolol"], "fake fake"
    )
    cli.assert_cli_output(
        ["tx", "match", "--only-signal=fake", "fake", "--", "lolol"],
        "fake - (Sample Signals) INVESTIGATION_SEED",
    )
