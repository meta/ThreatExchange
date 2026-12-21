# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import shutil
import typing as t

import pytest

from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
)
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI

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


def _delete_exchange_store(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    """Leave only the legacy fetched state, as from before this store existed"""
    state_dir = te_cli._state_dir
    shutil.rmtree(state_dir / "exchange_status")
    shutil.rmtree(state_dir / "exchange_data")
    for f in state_dir.glob("bank_content*"):
        f.unlink()
    assert _content(te_cli) == []


def test_fetch_after_upgrade_copies_legacy_state(
    te_cli: ThreatExchangeCLIE2eHelper,
    exchange_file: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Legacy fetched state is copied once, and the fetch resumes from it"""
    _write(exchange_file, PDQ_A, PDQ_B)
    te_cli.cli_call("fetch")
    _delete_exchange_store(te_cli)
    capsys.readouterr()

    _write(exchange_file, PDQ_B, PDQ_C)
    te_cli.cli_call("fetch")
    assert capsys.readouterr().err.count("Copying 2 previously fetched") == 1
    # Resumed, not started over: PDQ_A was copied, and still matches
    assert _content(te_cli) == [("1", PDQ_A), ("2", PDQ_B), ("3", PDQ_C)]
    assert "pdq" in te_cli.cli_call("match", "pdq", PDQ_A)
    assert "pdq" in te_cli.cli_call("match", "pdq", PDQ_C)

    te_cli.cli_call("fetch")
    assert "Copying" not in capsys.readouterr().err


def test_no_legacy_copy_after_a_completed_fetch(
    te_cli: ThreatExchangeCLIE2eHelper,
    exchange_file: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    Once the exchange store has completed a fetch, a missing checkpoint means
    start over (e.g. `fetch --clear` was interrupted before clearing the
    legacy state), not copy the legacy state back.
    """
    _write(exchange_file, PDQ_A, PDQ_B)
    te_cli.cli_call("fetch")
    store = FileExchangeAndBankStore([LocalFileSignalExchangeAPI], te_cli._state_dir)
    store.exchange_request_full_refetch("EX")
    capsys.readouterr()

    _write(exchange_file, PDQ_B, PDQ_C)
    te_cli.cli_call("fetch")
    assert "Copying" not in capsys.readouterr().err
    assert _content(te_cli) == [("2", PDQ_B), ("3", PDQ_C)]
    assert te_cli.cli_call("match", "pdq", PDQ_A) == ""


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


def test_fetch_reads_uploads_and_feedback(
    te_cli: ThreatExchangeCLIE2eHelper, exchange_file: pathlib.Path
) -> None:
    _write(exchange_file, PDQ_A, PDQ_B)
    exchange_file.with_name("signals.txt.uploads").write_text(f"pdq {PDQ_C}\n")
    exchange_file.with_name("signals.txt.feedback").write_text(
        f"pdq {PDQ_A} ON_PLATFORM\npdq {PDQ_B} NEGATIVE_CLASS\n"
    )
    te_cli.cli_call("fetch")
    assert sorted(te_cli.cli_call("dataset", "csv").splitlines()[1:]) == sorted(
        [
            f"pdq,{PDQ_A},EX,INVESTIGATION_SEED,",
            f"pdq,{PDQ_B},EX,DISPUTED,",
            f"pdq,{PDQ_C},EX,POSITIVE_CLASS,",
        ]
    )
