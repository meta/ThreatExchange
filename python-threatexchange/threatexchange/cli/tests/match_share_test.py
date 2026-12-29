# Copyright (c) Meta Platforms, Inc. and affiliates.

"""`tx match` sharing matches with exchanges set to share them"""

import pathlib
import tempfile
import typing as t

import pytest

from threatexchange.cli.cli_config import CLISettings, CliState
from threatexchange.cli.main import _get_settings
from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
    _load_record,
    record_key_to_str,
)
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.content_base import RotationType
from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI
from threatexchange.signal_type.pdq.signal import PdqSignal

A_PDQ = "a" * 64
# One bit from A_PDQ, so it matches too
NEAR_PDQ = "b" + "a" * 63
# A PDQ index with only one hash doesn't match after it's saved and loaded,
# so exchanges also get a hash that matches nothing here.
OTHER_PDQ = "0" * 64
PHOTO = (
    pathlib.Path(__file__).resolve().parents[4] / "pdq/data/bridge-mods/aaa-orig.jpg"
)


def _add_exchange(
    cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    name: str = "EX",
    hashes: t.Sequence[str] = (A_PDQ,),
    share: bool = True,
) -> pathlib.Path:
    file = tmp_path / f"{name}.txt"
    file.write_text("".join(f"pdq {h}\n" for h in (*hashes, OTHER_PDQ)))
    args = ["config", "collab", "edit", "local_file", "-C", name, f"--file={file}"]
    if share:
        args.append("--share-matched")
    cli.cli_call(*args)
    return file


def _feedback(file: pathlib.Path) -> t.List[str]:
    path = pathlib.Path(f"{file}.feedback")
    return path.read_text().splitlines() if path.exists() else []


def _settings(cli: ThreatExchangeCLIE2eHelper) -> CLISettings:
    state_dir = cli._state_dir
    return _get_settings(CliState([], state_dir).get_persistent_config(), state_dir)[0]


def _opinion(
    cli: ThreatExchangeCLIE2eHelper, name: str, key: t.Any
) -> t.Tuple[t.Optional[str], bool]:
    store = _settings(cli).exchanges
    assert isinstance(store, FileExchangeAndBankStore)
    with store._open_exchange_data(name) as db:
        local = _load_record(
            db[record_key_to_str(key).encode()],
            LocalFileSignalExchangeAPI.get_record_cls(),
        ).local
    return local.opinion, local.opinion_synced


def _match(
    cli: ThreatExchangeCLIE2eHelper,
    capsys: pytest.CaptureFixture[str],
    *args: str,
) -> t.Tuple[str, t.List[str]]:
    """stdout, and the stderr lines the command printed"""
    capsys.readouterr()
    out = cli.cli_call("match", *args)
    err = [
        line
        for line in capsys.readouterr().err.splitlines()
        if not line.startswith("Calling: ")
    ]
    return out, err


def test_shares_match_once(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file = _add_exchange(te_cli, tmp_path)
    te_cli.cli_call("fetch")

    out, err = _match(te_cli, capsys, "pdq", A_PDQ)
    assert out == "pdq 0 (EX) INVESTIGATION_SEED\n"
    assert err == ["EX matches: 1 shared"]
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]
    assert _opinion(te_cli, "EX", ("pdq", A_PDQ)) == ("ON_PLATFORM", True)

    # Matching again sends nothing, and says nothing
    assert _match(te_cli, capsys, "pdq", A_PDQ) == (out, [])
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]


def test_no_sharing_changes_nothing(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file = _add_exchange(te_cli, tmp_path, share=False)
    te_cli.cli_call("fetch")
    assert _match(te_cli, capsys, "pdq", A_PDQ) == (
        "pdq 0 (EX) INVESTIGATION_SEED\n",
        [],
    )
    assert not pathlib.Path(f"{file}.feedback").exists()
    assert _opinion(te_cli, "EX", ("pdq", A_PDQ)) == (None, True)


def test_disabled_exchange_not_sent(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file = _add_exchange(te_cli, tmp_path)
    te_cli.cli_call("fetch")
    te_cli.cli_call(
        "config", "collab", "edit", "local_file", "EX", f"--file={file}", "--disable"
    )
    # Its bank still matches
    assert _match(te_cli, capsys, "pdq", A_PDQ)[1] == []
    assert _feedback(file) == []
    assert _opinion(te_cli, "EX", ("pdq", A_PDQ)) == (None, True)


def test_shares_every_record_found(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Without -A only one match per exchange is printed, but all are shared"""
    file = _add_exchange(te_cli, tmp_path, hashes=(A_PDQ, NEAR_PDQ))
    plain = _add_exchange(te_cli, tmp_path, "PLAIN", share=False)
    te_cli.cli_call("fetch")

    out, err = _match(te_cli, capsys, "pdq", A_PDQ)
    assert out.count("(EX)") == 1
    assert err == ["EX matches: 2 shared"]
    assert sorted(_feedback(file)) == [
        f"pdq {A_PDQ} ON_PLATFORM",
        f"pdq {NEAR_PDQ} ON_PLATFORM",
    ]
    assert _feedback(plain) == []


def test_labeled_record_not_sent(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file = _add_exchange(te_cli, tmp_path)
    te_cli.cli_call("fetch")
    te_cli.cli_call("label", "confirmed", "pdq", A_PDQ)

    assert _match(te_cli, capsys, "pdq", A_PDQ)[1] == []
    assert _feedback(file) == []
    assert _opinion(te_cli, "EX", ("pdq", A_PDQ)) == ("POSITIVE_CLASS", False)


def test_ignore_bank_suppresses_sharing(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file = _add_exchange(te_cli, tmp_path)
    te_cli.cli_call("fetch")
    # Stores no opinion, only the GLOBAL-IGNORE bank content
    te_cli.cli_call("label", "ignore", "--global", "pdq", A_PDQ)

    assert _match(te_cli, capsys, "pdq", A_PDQ) == ("", [])
    assert _feedback(file) == []
    assert _opinion(te_cli, "EX", ("pdq", A_PDQ)) == (None, True)


def test_failed_share_is_kept_and_retried(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file = _add_exchange(te_cli, tmp_path)
    te_cli.cli_call("fetch")

    def fail(*args: t.Any, **kwargs: t.Any) -> None:
        raise RuntimeError("no network")

    with monkeypatch.context() as m:
        m.setattr(LocalFileSignalExchangeAPI, "submit_matched", fail)
        # The exit code and stdout don't change
        out, err = _match(te_cli, capsys, "pdq", A_PDQ)
    assert out == "pdq 0 (EX) INVESTIGATION_SEED\n"
    assert err == [
        "EX matches: 0 shared, 1 failed (RuntimeError: no network)",
        "Couldn't share 1 match(es). They're saved, and retried the next time "
        "content matches them.",
    ]
    assert _opinion(te_cli, "EX", ("pdq", A_PDQ)) == ("ON_PLATFORM", False)

    assert _match(te_cli, capsys, "pdq", A_PDQ) == (out, ["EX matches: 1 shared"])
    assert _feedback(file) == [f"pdq {A_PDQ} ON_PLATFORM"]


def test_client_failure_fails_every_match(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file = _add_exchange(te_cli, tmp_path, hashes=(A_PDQ, NEAR_PDQ))
    te_cli.cli_call("fetch")

    def fail(*args: t.Any, **kwargs: t.Any) -> None:
        raise ValueError("no credentials")

    monkeypatch.setattr(FileExchangeAndBankStore, "exchange_get_client", fail)
    err = _match(te_cli, capsys, "pdq", A_PDQ)[1]
    assert err[0] == "EX matches: 0 shared, 2 failed (ValueError: no credentials)"
    assert _feedback(file) == []


def test_label_during_send_stays_pending(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A label stored while the match is being sent isn't marked synced"""
    _add_exchange(te_cli, tmp_path)
    te_cli.cli_call("fetch")
    submit = LocalFileSignalExchangeAPI.submit_matched

    def label_then_submit(self: LocalFileSignalExchangeAPI, record: t.Any) -> None:
        _settings(te_cli).exchanges.exchange_set_opinion(
            "EX", record.key, SignalOpinionCategory.NEGATIVE_CLASS, [PdqSignal]
        )
        submit(self, record)

    monkeypatch.setattr(LocalFileSignalExchangeAPI, "submit_matched", label_then_submit)
    assert _match(te_cli, capsys, "pdq", A_PDQ)[1] == ["EX matches: 1 shared"]
    assert _opinion(te_cli, "EX", ("pdq", A_PDQ)) == ("NEGATIVE_CLASS", False)


@pytest.mark.parametrize("rotation", [None, RotationType.ROTATE90])
def test_shares_photo_matches(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    rotation: t.Optional[RotationType],
) -> None:
    """A photo, or with -R a rotation of it, shares the hash that matched"""
    image = PHOTO.read_bytes()
    if rotation is not None:
        image = PhotoContent.all_simple_rotations(image)[rotation]
    with tempfile.NamedTemporaryFile(suffix=".jpg") as f:
        f.write(image)
        f.flush()
        pdq = PdqSignal.hash_from_file(pathlib.Path(f.name))
    file = _add_exchange(te_cli, tmp_path, hashes=(pdq,))
    te_cli.cli_call("fetch")

    args = ("-R",) if rotation else ()
    out, err = _match(te_cli, capsys, *args, "photo", str(PHOTO))
    assert "(EX)" in out
    assert "EX matches: 1 shared" in err
    assert _feedback(file) == [f"pdq {pdq} ON_PLATFORM"]
