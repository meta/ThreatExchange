# Copyright (c) Meta Platforms, Inc. and affiliates.

"""`tx dataset share-sync` sending the matches that `tx match` couldn't share"""

import pathlib
import typing as t

import pytest

from threatexchange.cli import match_share
from threatexchange.cli.cli_config import CLISettings, CliState
from threatexchange.cli.main import _get_settings
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    SqliteExchangeAndBankStore,
)
from threatexchange.cli.tests.e2e_test_helper import (
    E2ETestSystemExit,
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI
from threatexchange.signal_type.pdq.signal import PdqSignal

A_PDQ = "a" * 64
# One bit from A_PDQ, so it matches too
NEAR_PDQ = "b" + "a" * 63
# Matches neither of the others
FAR_PDQ = "f" * 64
# A PDQ index with only one hash doesn't match after it's saved and loaded,
# so exchanges also get a hash that matches nothing here.
OTHER_PDQ = "0" * 64


class _Fail:
    """Makes submit_matched fail while on"""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.on = True
        submit = LocalFileSignalExchangeAPI.submit_matched

        def submit_matched(api: LocalFileSignalExchangeAPI, record: t.Any) -> None:
            if self.on:
                raise RuntimeError("no network")
            submit(api, record)

        monkeypatch.setattr(
            LocalFileSignalExchangeAPI, "submit_matched", submit_matched
        )


def _edit(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path, name: str, *args: str
) -> None:
    file = tmp_path / f"{name}.txt"
    cli.cli_call(
        "config", "collab", "edit", "local_file", name, f"--file={file}", *args
    )


def _add_exchange(
    cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    name: str = "EX",
    hashes: t.Sequence[str] = (A_PDQ,),
) -> pathlib.Path:
    file = tmp_path / f"{name}.txt"
    file.write_text("".join(f"pdq {h}\n" for h in (*hashes, OTHER_PDQ)))
    _edit(cli, tmp_path, name, "-C", "--share-matched")
    return file


def _feedback(file: pathlib.Path) -> t.List[str]:
    path = pathlib.Path(f"{file}.feedback")
    return sorted(path.read_text().splitlines()) if path.exists() else []


def _settings(cli: ThreatExchangeCLIE2eHelper) -> CLISettings:
    state_dir = cli._state_dir
    return _get_settings(CliState([], state_dir).get_persistent_config(), state_dir)[0]


def _sync(
    cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    *args: str,
) -> t.Tuple[str, t.List[str], int]:
    """stdout, the stderr lines the command printed, and the exit code"""
    capsys.readouterr()
    code = 0
    try:
        out = cli.cli_call("dataset", "share-sync", *args)
    except E2ETestSystemExit as e:
        out, code = "", e.returncode
    err = [
        line
        for line in capsys.readouterr().err.splitlines()
        if not line.startswith("Calling: ")
    ]
    return out, err, code


@pytest.fixture
def failed_match(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> t.Tuple[pathlib.Path, _Fail]:
    """An exchange whose match of A_PDQ `tx match` couldn't share"""
    file = _add_exchange(te_cli, tmp_path)
    te_cli.cli_call("fetch")
    fail = _Fail(monkeypatch)
    te_cli.cli_call("match", "pdq", A_PDQ)
    fail.on = False
    assert _feedback(file) == []
    return file, fail


def test_sync_sends_failed_match(
    te_cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    failed_match: t.Tuple[pathlib.Path, _Fail],
) -> None:
    file, _ = failed_match
    assert _sync(te_cli, capsys) == (
        "EX matches: 1 shared\nTotal matches: 1 shared\n",
        [],
        0,
    )
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]
    assert _sync(te_cli, capsys) == ("Nothing to share\n", [], 0)
    # And tx match doesn't send it again
    te_cli.cli_call("match", "pdq", A_PDQ)
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]


def test_sync_failure(
    te_cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    failed_match: t.Tuple[pathlib.Path, _Fail],
) -> None:
    file, fail = failed_match
    fail.on = True
    with pytest.raises(Exception) as e:
        te_cli.cli_call("dataset", "share-sync")
    assert getattr(e.value, "returncode", None) == 1
    assert "Couldn't share 1 match(es). Retry with: tx dataset share-sync" in str(
        e.value
    )
    err = capsys.readouterr().err
    assert "EX: failed to share match " in err
    assert "RuntimeError: no network" in err
    assert "Traceback" not in err

    fail.on = False
    assert _sync(te_cli, capsys)[0] == "EX matches: 1 shared\nTotal matches: 1 shared\n"
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]


def test_sync_all_and_debug(
    te_cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    failed_match: t.Tuple[pathlib.Path, _Fail],
) -> None:
    _, fail = failed_match
    fail.on = True
    with pytest.raises(Exception):
        te_cli.cli_call("dataset", "share-sync", "--debug")
    err = capsys.readouterr().err
    assert "EX: failed to share match " in err
    assert "Traceback (most recent call last)" in err
    assert "raise RuntimeError" in err

    fail.on = False
    out, err_lines, code = _sync(te_cli, capsys, "-P")
    assert (out, code) == ("EX matches: 1 shared\nTotal matches: 1 shared\n", 0)
    assert err_lines == [f'EX: shared match ["pdq", "{A_PDQ}"]']


def test_sync_held_until_sharing_is_on(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    failed_match: t.Tuple[pathlib.Path, _Fail],
) -> None:
    file, _ = failed_match
    _edit(te_cli, tmp_path, "EX", "--share-matched=0")
    assert _sync(te_cli, capsys) == ("Nothing to share\n", [], 0)
    assert _sync(te_cli, capsys, "--exchange", "EX") == (
        "EX matches: 1 held (match sharing is off or the exchange is disabled)\n"
        "Total matches: 1 held (match sharing is off or the exchange is disabled)\n",
        [],
        0,
    )
    # A disabled exchange holds its matches too
    _edit(te_cli, tmp_path, "EX", "--share-matched", "--disable")
    assert _sync(te_cli, capsys, "-e", "EX")[0].startswith("EX matches: 1 held")
    assert _feedback(file) == []

    _edit(te_cli, tmp_path, "EX", "--enable")
    assert _sync(te_cli, capsys)[0] == "EX matches: 1 shared\nTotal matches: 1 shared\n"
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]


def test_sync_unsupported(
    te_cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    failed_match: t.Tuple[pathlib.Path, _Fail],
) -> None:
    # As if the API no longer had ExchangeWithMatchedOnPlatform. A real API
    # without it can't have stored matches.
    monkeypatch.setattr(match_share, "_get_api_cls", lambda *_: None)
    assert _sync(te_cli, capsys) == ("Nothing to share\n", [], 0)
    assert _sync(te_cli, capsys, "-e", "EX")[0] == (
        "EX matches: 1 unsupported\nTotal matches: 1 unsupported\n"
    )


def test_sync_client_failure(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file = _add_exchange(te_cli, tmp_path, hashes=(A_PDQ, NEAR_PDQ))
    te_cli.cli_call("fetch")
    _Fail(monkeypatch)
    te_cli.cli_call("match", "pdq", A_PDQ)

    def no_client(*args: t.Any, **kwargs: t.Any) -> None:
        raise ValueError("no credentials")

    monkeypatch.setattr(SqliteExchangeAndBankStore, "exchange_get_client", no_client)
    capsys.readouterr()
    with pytest.raises(Exception):
        te_cli.cli_call("dataset", "share-sync")
    err = capsys.readouterr().err.splitlines()
    assert [line for line in err if line.startswith("EX:")] == [
        "EX: failed to connect: ValueError: no credentials"
    ]
    assert _feedback(file) == []


def test_sync_leaves_labels_alone(
    te_cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    failed_match: t.Tuple[pathlib.Path, _Fail],
) -> None:
    """A label stored during the send stays unsynced, and isn't sent"""
    file, _ = failed_match
    submit = LocalFileSignalExchangeAPI.submit_matched

    def label_then_submit(api: LocalFileSignalExchangeAPI, record: t.Any) -> None:
        other = _settings(te_cli)
        other.exchanges.exchange_set_opinion(
            "EX", record.key, SignalOpinionCategory.NEGATIVE_CLASS, [PdqSignal]
        )
        other.commit()
        submit(api, record)

    monkeypatch.setattr(LocalFileSignalExchangeAPI, "submit_matched", label_then_submit)
    assert _sync(te_cli, capsys)[0] == "EX matches: 1 shared\nTotal matches: 1 shared\n"
    (unsynced,) = _settings(te_cli).exchanges.exchange_yield_unsynced_opinions("EX")
    assert unsynced.opinion == SignalOpinionCategory.NEGATIVE_CLASS
    # Feedback isn't sent yet, nor counted
    assert _sync(te_cli, capsys) == ("Nothing to share\n", [], 0)
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]


def test_sync_only_and_exchange(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = {name: _add_exchange(te_cli, tmp_path, name) for name in ("A", "B")}
    te_cli.cli_call("fetch")
    fail = _Fail(monkeypatch)
    te_cli.cli_call("match", "pdq", A_PDQ)
    fail.on = False

    assert _sync(te_cli, capsys, "--only", "uploads") == ("Nothing to share\n", [], 0)
    assert _sync(te_cli, capsys, "--only", "matches", "-e", "B")[0] == (
        "B matches: 1 shared\nTotal matches: 1 shared\n"
    )
    assert _feedback(files["A"]) == []
    assert _sync(te_cli, capsys, "--only", "uploads", "matches")[0] == (
        "A matches: 1 shared\nTotal matches: 1 shared\n"
    )
    assert _feedback(files["A"]) == [f"pdq {A_PDQ} ON_PLATFORM"]


def test_sync_uploads_and_matches(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    failed_match: t.Tuple[pathlib.Path, _Fail],
) -> None:
    file, _ = failed_match
    _edit(te_cli, tmp_path, "EX", "--share-uploads")
    # Far from A_PDQ: labeling a match would replace the pending match
    te_cli.cli_call("label", "confirmed", "--bank", "-e", "EX", "pdq", FAR_PDQ)
    out, err, code = _sync(te_cli, capsys, "--print-each")
    assert (out, code) == (
        "EX uploads: 1 uploaded\n"
        "EX matches: 1 shared\n"
        "Total uploads: 1 uploaded\n"
        "Total matches: 1 shared\n",
        0,
    )
    assert err == [
        f"EX: uploaded pdq {FAR_PDQ}",
        f'EX: shared match ["pdq", "{A_PDQ}"]',
    ]
    assert pathlib.Path(f"{file}.uploads").read_text() == f"pdq {FAR_PDQ}\n"
