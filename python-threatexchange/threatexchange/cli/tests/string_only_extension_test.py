# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Commands work with an extension from before SignalType2"""

import pathlib

import pytest

from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)

EXTENSION = "threatexchange.cli.tests.fake_string_only_extension"
LOWER_MATCH = "lower - (SAMPLE_SIGNALS) INVESTIGATION_SEED"
CONTAINS_MATCH = "contains - (SAMPLE_SIGNALS) INVESTIGATION_SEED"


@pytest.fixture
def cli(te_cli: ThreatExchangeCLIE2eHelper) -> ThreatExchangeCLIE2eHelper:
    te_cli.cli_call("config", "extensions", "add", EXTENSION)
    return te_cli


def test_add_warns(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    te_cli.cli_call("config", "extensions", "add", EXTENSION)
    err = capsys.readouterr().err
    assert "LowerSignal needs to extend SignalType2" in err
    assert "ContainsSignal needs to extend" in err


def test_hash(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.assert_cli_output(
        ["hash", "-S", "lower", "--", "A Lower Example"], "lower a lower example"
    )


@pytest.mark.parametrize(
    "args",
    [
        ("-S", "lower", "--", "A Lower Example"),
        ("lower", "a lower example"),
        # This compares the signal's type to the one given
        ("-S", "lower", "a lower example"),
    ],
)
def test_match(cli: ThreatExchangeCLIE2eHelper, args: tuple[str, ...]) -> None:
    cli.assert_cli_output(["match", *args], LOWER_MATCH)


def test_match_history(
    cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    cli.cli_call("match", "-S", "lower", "--", "A Lower Example")
    (history_id,) = [
        line for line in capsys.readouterr().err.splitlines() if line.startswith("m")
    ]
    cli.assert_cli_output(["match", history_id], LOWER_MATCH)
    cli.assert_cli_output(["match", "-S", "lower", history_id], LOWER_MATCH)


def test_match_authored(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.assert_cli_output(
        ["match", "-S", "contains", "--", "hay needle hay"], CONTAINS_MATCH
    )
    cli.assert_cli_output(["match", "-S", "contains", "--", "only hay"], "")
    cli.assert_cli_usage_error(
        ["match", "contains", "needle"], "contains signals can't be matched"
    )


@pytest.mark.parametrize(
    "args",
    [
        ("-S", "lower", "--", "A Lower Example"),
        ("lower", "a lower example"),
        ("-S", "lower", "a lower example"),
    ],
)
def test_label(cli: ThreatExchangeCLIE2eHelper, args: tuple[str, ...]) -> None:
    cli.cli_call("fetch")
    cli.assert_cli_output(
        ["label", "confirmed", *args],
        'SAMPLE_SIGNALS ["lower", "a lower example"] POSITIVE_CLASS',
    )


def test_label_same_signal_once(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    """Content and its signal value are the same, so they're banked once"""
    cli.cli_call("fetch")
    text = tmp_path / "input.txt"
    text.write_text("A Lower Example")
    lines = cli.cli_call(
        "label", "confirmed", "--bank", "-S", "lower", str(text), "a lower example"
    ).splitlines()
    banked = [line for line in lines if line.startswith("SAMPLE_SIGNALS-CONFIRMED ")]
    assert len(banked) == 2, lines
    assert banked[0] == banked[1]


def test_classify(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.cli_call("fetch")
    out = cli.cli_call(
        "classify", "-c", "signal_type_match", "text", "--", "A Lower Example"
    )
    assert "SAMPLE_SIGNALS" in out


def test_exchange_that_returns_its_own_class(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.cli_call("config", "collab", "edit", "lower_api", "-C", "LOWER")
    cli.cli_call("fetch")
    cli.assert_cli_output(
        ["match", "-S", "lower", "--", "A Lower Example"],
        "lower - (LOWER) INVESTIGATION_SEED",
    )
    cli.assert_cli_output(["dataset", "-s", "lower"], "lower: 2")
