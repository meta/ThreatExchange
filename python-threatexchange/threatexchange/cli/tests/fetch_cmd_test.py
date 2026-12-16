# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import shutil
import typing as t

import pytest

from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)

PDQ_A = "a" * 64
PDQ_B = "b" * 64
PDQ_C = "c" * 64


@pytest.fixture
def exchange_file(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> pathlib.Path:
    file = tmp_path / "signals.txt"
    file.write_text("")
    te_cli.cli_call(
        "config", "collab", "edit", "local_file", "-C", "EX", f"--file={file}"
    )
    return file


def _write(file: pathlib.Path, *pdqs: str) -> None:
    file.write_text("".join(f"pdq {pdq}\n" for pdq in pdqs))


def _content(te_cli: ThreatExchangeCLIE2eHelper) -> t.List[t.Tuple[str, str]]:
    """(content id, pdq) of each content in the EX bank"""
    lines = te_cli.cli_call("bank", "content", "EX").splitlines()
    return [(line.split()[0], line.split()[3]) for line in lines]


def test_fetch_fills_exchange_bank(
    te_cli: ThreatExchangeCLIE2eHelper, exchange_file: pathlib.Path
) -> None:
    _write(exchange_file, PDQ_A, PDQ_B)
    te_cli.cli_call("fetch")
    assert _content(te_cli) == [("1", PDQ_A), ("2", PDQ_B)]
    # Fetching again doesn't duplicate content
    te_cli.cli_call("fetch")
    assert _content(te_cli) == [("1", PDQ_A), ("2", PDQ_B)]


def test_clear_refetches_and_deletes_what_is_gone(
    te_cli: ThreatExchangeCLIE2eHelper, exchange_file: pathlib.Path
) -> None:
    _write(exchange_file, PDQ_A, PDQ_B)
    te_cli.cli_call("fetch")

    # --clear keeps what was fetched until the next fetch is done
    _write(exchange_file, PDQ_A, PDQ_C)
    te_cli.cli_call("fetch", "--clear")
    assert _content(te_cli) == [("1", PDQ_A), ("2", PDQ_B)]

    # A fetch stopped early by limits doesn't delete anything yet
    te_cli.cli_call("fetch", "--limit=1")
    assert _content(te_cli) == [("1", PDQ_A), ("2", PDQ_B), ("3", PDQ_C)]

    te_cli.cli_call("fetch")
    assert _content(te_cli) == [("1", PDQ_A), ("3", PDQ_C)]
    assert "pdq" in te_cli.cli_call("match", "pdq", PDQ_C)


def test_fetch_after_upgrade(
    te_cli: ThreatExchangeCLIE2eHelper, exchange_file: pathlib.Path
) -> None:
    """State from before the exchange store had fetched data is refetched"""
    _write(exchange_file, PDQ_A)
    te_cli.cli_call("fetch")
    state_dir = te_cli._state_dir
    shutil.rmtree(state_dir / "exchange_status")
    shutil.rmtree(state_dir / "exchange_data")
    for f in state_dir.glob("bank_content*"):
        f.unlink()
    assert _content(te_cli) == []

    # (A PDQ index with one hash doesn't match after it's saved and loaded)
    _write(exchange_file, PDQ_B, PDQ_C)
    te_cli.cli_call("fetch")
    # Both stores start over, so the legacy one drops PDQ_A too
    assert _content(te_cli) == [("1", PDQ_B), ("2", PDQ_C)]
    assert te_cli.cli_call("match", "pdq", PDQ_A) == ""
    assert "pdq" in te_cli.cli_call("match", "pdq", PDQ_B)


def test_delete_exchange_deletes_fetched_data(
    te_cli: ThreatExchangeCLIE2eHelper, exchange_file: pathlib.Path
) -> None:
    _write(exchange_file, PDQ_A)
    te_cli.cli_call("fetch")
    te_cli.cli_call("config", "collab", "delete", "EX")
    assert te_cli.cli_call("bank", "list") == ""

    te_cli.cli_call(
        "config", "collab", "edit", "local_file", "-C", "EX", f"--file={exchange_file}"
    )
    assert _content(te_cli) == []
    te_cli.cli_call("fetch")
    assert _content(te_cli) == [("2", PDQ_A)]
