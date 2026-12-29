# Copyright (c) Meta Platforms, Inc. and affiliates.

"""How `tx match` prints matches in exchange, confirmed and ignore banks"""

import pathlib
import typing as t

import pytest

from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)

FETCHED = "helo world"
NEW = "a new thing"
PHOTO = (
    pathlib.Path(__file__).resolve().parents[4] / "pdq/data/bridge-mods/aaa-orig.jpg"
)


@pytest.fixture
def cli(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> ThreatExchangeCLIE2eHelper:
    """With the exchange EX, which shares matches, and has one text as content 1"""
    file = tmp_path / "EX.txt"
    file.write_text(f"raw_text {FETCHED}\n")
    te_cli.cli_call(
        *("config", "collab", "edit", "local_file", "-C", "EX"),
        *(f"--file={file}", "--share-matched"),
    )
    te_cli.cli_call("fetch")
    return te_cli


def _label(cli: ThreatExchangeCLIE2eHelper, label: str, text: str) -> None:
    cli.cli_call("label", label, "--bank", "--exchange=EX", "raw_text", text)


def _match(cli: ThreatExchangeCLIE2eHelper, text: str, *flags: str) -> t.List[str]:
    return cli.cli_call("match", *flags, "--", text).splitlines()


def test_confirmed_bank(cli: ThreatExchangeCLIE2eHelper) -> None:
    assert _match(cli, NEW) == []
    _label(cli, "confirmed", NEW)
    assert _match(cli, NEW) == ["raw_text 100% (EX-CONFIRMED) POSITIVE_CLASS"]
    assert _match(cli, NEW, "--bank-content") == ["EX-CONFIRMED 2 raw_text 100%"]


def test_exchange_and_confirmed_banks(cli: ThreatExchangeCLIE2eHelper) -> None:
    _label(cli, "confirmed", FETCHED)
    assert _match(cli, FETCHED) == [
        "raw_text 100% (EX) INVESTIGATION_SEED",
        "raw_text 100% (EX-CONFIRMED) POSITIVE_CLASS",
    ]
    assert _match(cli, FETCHED, "--bank-content") == [
        "EX 1 raw_text 100%",
        "EX-CONFIRMED 2 raw_text 100%",
    ]


def test_one_match_per_bank_without_all(cli: ThreatExchangeCLIE2eHelper) -> None:
    # Long enough that one different letter still matches
    near = [f"the quick brown fox jumps over the lazy do{c}" for c in "gt"]
    for text in near:
        _label(cli, "confirmed", text)
    line = "raw_text {} (EX-CONFIRMED) POSITIVE_CLASS"
    assert _match(cli, near[0]) == [line.format("100%")]
    assert _match(cli, near[0], "--all") == [line.format("100%"), line.format("97%")]
    assert _match(cli, near[0], "--bank-content") == ["EX-CONFIRMED 2 raw_text 100%"]
    assert _match(cli, near[0], "--bank-content", "--all") == [
        "EX-CONFIRMED 2 raw_text 100%",
        "EX-CONFIRMED 3 raw_text 97%",
    ]


def test_ignore_bank(cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path) -> None:
    _label(cli, "confirmed", NEW)
    _label(cli, "ignore", NEW)
    cli.cli_call("label", "ignore", "--global", "raw_text", FETCHED)
    for text in (NEW, FETCHED):
        assert _match(cli, text) == []
        assert _match(cli, text, "--bank-content") == []

    show = "--show-false-positives"
    assert _match(cli, NEW, show) == [
        "raw_text 100% (EX-CONFIRMED) POSITIVE_CLASS",
        "raw_text 100% (EX-IGNORE) NEGATIVE_CLASS",
    ]
    assert _match(cli, FETCHED, show) == [
        "raw_text 100% (EX) INVESTIGATION_SEED",
        "raw_text 100% (GLOBAL-IGNORE) NEGATIVE_CLASS",
    ]
    assert _match(cli, FETCHED, show, "--bank-content") == [
        "EX 1 raw_text 100%",
        "GLOBAL-IGNORE 4 raw_text 100%",
    ]
    # Showing a suppressed match doesn't share it
    assert not (tmp_path / "EX.txt.feedback").exists()


def test_bank_content_format_still_shares(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    assert _match(cli, FETCHED, "--bank-content") == ["EX 1 raw_text 100%"]
    feedback = tmp_path / "EX.txt.feedback"
    assert feedback.read_text() == f"raw_text {FETCHED} ON_PLATFORM\n"


def test_bank_content_format_without_distance(
    te_cli: ThreatExchangeCLIE2eHelper,
) -> None:
    lines = _match(te_cli, "bball now?", "--bank-content")
    assert [(len(l.split()), l.split()[2:]) for l in lines] == [
        (4, ["raw_text", "100%"]),
        (4, ["trend_query", "-"]),
    ]


def test_bank_content_format_with_rotations(
    te_cli: ThreatExchangeCLIE2eHelper,
) -> None:
    out = te_cli.cli_call(
        "match", "--rotations", "--bank-content", "photo", str(PHOTO)
    ).splitlines()
    assert len(out) == 1
    bank, content_id, signal_type, distance = out[0].split()
    assert (bank, signal_type, distance) == ("SAMPLE_SIGNALS", "pdq[ORIGINAL]", "16")
    assert content_id.isdigit()


def test_bank_content_format_needs_current_indices(
    cli: ThreatExchangeCLIE2eHelper,
) -> None:
    (cli._state_dir / "index" / "url.index").write_bytes(b"old index")
    with pytest.raises(CommandError, match="Run `threatexchange fetch`"):
        _match(cli, FETCHED, "--bank-content")
    cli.cli_call("fetch")
    assert _match(cli, FETCHED, "--bank-content") == ["EX 1 raw_text 100%"]
