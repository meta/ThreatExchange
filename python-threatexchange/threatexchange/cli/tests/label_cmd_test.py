# Copyright (c) Meta Platforms, Inc. and affiliates.

import io
import pathlib

import pytest

from threatexchange.classifier.signal_type_match import SignalTypeMatchClassifier
from threatexchange.cli.cli_config import CLISettings, CliState
from threatexchange.cli.main import _get_settings
from threatexchange.cli.storage.tests.store_test_helper import (
    open_history_store,
    open_store,
)
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    SqliteExchangeAndBankStore,
    RecordOpinion,
)
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.storage.interfaces import BankConfig, SignalQueryHistoryRecord

PHOTO = str(
    pathlib.Path(__file__).parent.parent.parent / "tests/hashing/resources/sample-b.jpg"
)
PHOTO_PDQ = "f8f8f0cee0f4a84f06370a22038f63f0b36e2ed596621e1d33e6b39c4e9c9b22"
# A PDQ index with only one hash doesn't match after it's saved and loaded,
# so exchanges also get a hash that matches nothing here.
OTHER_PDQ = "0" * 64
PHOTO_KEY = f'["pdq", "{PHOTO_PDQ}"]'
A_PDQ = "a" * 64
B_PDQ = "b" * 64


@pytest.fixture
def cli(te_cli: ThreatExchangeCLIE2eHelper) -> ThreatExchangeCLIE2eHelper:
    te_cli.COMMON_CALL_ARGS = ("label",)
    return te_cli


def _add_exchange(
    cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    name: str,
    *pdqs: str,
) -> None:
    file = tmp_path / f"{name}.txt"
    file.write_text("".join(f"pdq {pdq}\n" for pdq in (*pdqs, OTHER_PDQ)))
    cli.cli_call(
        "tx", "config", "collab", "edit", "local_file", "-C", name, f"--file={file}"
    )


def _fetch(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.cli_call("tx", "fetch")


def _bank_content(cli: ThreatExchangeCLIE2eHelper, *args: str) -> str:
    return cli.cli_call("tx", "bank", "content", *args)


def _label_bank_content(cli: ThreatExchangeCLIE2eHelper) -> str:
    """Bank content, without the content of exchange banks"""
    return "".join(
        line
        for line in _bank_content(cli).splitlines(keepends=True)
        if line.split()[1].endswith(("-CONFIRMED", "-IGNORE"))
    )


def _store(cli: ThreatExchangeCLIE2eHelper) -> SqliteExchangeAndBankStore:
    return open_store([LocalFileSignalExchangeAPI], cli._state_dir)


def _settings(cli: ThreatExchangeCLIE2eHelper) -> CLISettings:
    state_dir = cli._state_dir
    return _get_settings(CliState([], state_dir).get_persistent_config(), state_dir)[0]


def _opinion(
    cli: ThreatExchangeCLIE2eHelper, name: str, signal: str, s_type: str = "pdq"
) -> RecordOpinion:
    """What's stored locally for a record of a local file exchange"""
    ret = _store(cli).record_opinion_get(name, (s_type, signal))
    assert ret is not None
    return ret


def test_bank_to_exchange_without_matches(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "EX")
    cli.assert_cli_usage_error(("confirmed", "--exchange=EX", PHOTO), "No exchange")
    assert _bank_content(cli) == ""

    cli.assert_cli_output(
        ("confirmed", "--bank", "--exchange=EX", PHOTO), "EX-CONFIRMED 1"
    )
    cli.assert_cli_output(("ignore", "-b", "-e", "EX", PHOTO), "EX-IGNORE 2")
    assert _bank_content(cli) == (
        f"1 EX-CONFIRMED pdq {PHOTO_PDQ}\n2 EX-IGNORE pdq {PHOTO_PDQ}\n"
    )
    assert _bank_content(cli, "1") == f"pdq {PHOTO_PDQ}\n"


def test_each_piped_line_is_an_item(
    cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add_exchange(cli, tmp_path, "EX")
    lines = f"pdq {A_PDQ}\npdq {B_PDQ}\n{PHOTO}\n"
    monkeypatch.setattr("sys.stdin", io.StringIO(lines))
    cli.assert_cli_output(
        ("confirmed", "--bank", "--exchange=EX"),
        ["EX-CONFIRMED 1", "EX-CONFIRMED 2", "EX-CONFIRMED 3"],
    )


def test_unknown_exchange(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.assert_cli_usage_error(("confirmed", "--bank", "--exchange=NOPE", PHOTO))


def test_bank_to_matched_exchanges(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "HAS_IT", PHOTO_PDQ)
    _add_exchange(cli, tmp_path, "ALSO", PHOTO_PDQ)
    _add_exchange(cli, tmp_path, "NOT_IT", A_PDQ)
    _fetch(cli)

    # Without --bank, matches are required, and only opinions are stored
    cli.assert_cli_output(
        ("confirmed", PHOTO),
        [f"ALSO {PHOTO_KEY} POSITIVE_CLASS", f"HAS_IT {PHOTO_KEY} POSITIVE_CLASS"],
    )
    cli.assert_cli_usage_error(("confirmed", "pdq", B_PDQ), "No exchange matches")
    cli.assert_cli_usage_error(("confirmed", "-e", "NOT_IT", PHOTO), "No exchange")
    assert _label_bank_content(cli) == ""

    # Content ids 1-6 are the fetched content of the exchanges
    cli.assert_cli_output(
        ("ignore", "--bank", PHOTO),
        [
            f"ALSO {PHOTO_KEY} NEGATIVE_CLASS",
            f"HAS_IT {PHOTO_KEY} NEGATIVE_CLASS",
            "ALSO-IGNORE 7",
            "HAS_IT-IGNORE 8",
        ],
    )
    cli.assert_cli_output(
        ("confirmed", "--bank", "-e", "HAS_IT", PHOTO),
        [f"HAS_IT {PHOTO_KEY} POSITIVE_CLASS", "HAS_IT-CONFIRMED 9"],
    )
    # Nothing is added if any input doesn't match
    cli.assert_cli_usage_error(("confirmed", "--bank", PHOTO, "--", "x"))
    cli.assert_cli_usage_error(("ignore", "--bank", "-S", "pdq", A_PDQ, B_PDQ))
    assert _opinion(cli, "NOT_IT", A_PDQ).opinion is None
    assert len(_label_bank_content(cli).splitlines()) == 3


def test_global_ignore(cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path) -> None:
    _add_exchange(cli, tmp_path, "EX")
    cli.assert_cli_output(("ignore", "--global", PHOTO), "GLOBAL-IGNORE 1")
    # Already in the bank
    cli.assert_cli_output(("ignore", "-g", "--bank", PHOTO), "GLOBAL-IGNORE 1")
    cli.assert_cli_usage_error(("ignore", "--global", "-e", "EX", PHOTO), "--global")
    cli.assert_cli_usage_error(("confirmed", "--global", PHOTO))
    assert _bank_content(cli, "GLOBAL-IGNORE").count("GLOBAL-IGNORE") == 1


def test_label_banks_store_what_they_suppress(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "EX")
    cli.cli_call("ignore", "--global", PHOTO)
    cli.cli_call("ignore", "--bank", "-e", "EX", PHOTO)
    cli.cli_call("confirmed", "--bank", "-e", "EX", PHOTO)

    banks = open_store([], tmp_path).get_banks()
    assert banks == {
        "EX": BankConfig("EX", 1.0),
        "EX-CONFIRMED": BankConfig("EX-CONFIRMED", 1.0),
        "EX-IGNORE": BankConfig("EX-IGNORE", 1.0, suppresses={"EX", "EX-CONFIRMED"}),
        "GLOBAL-IGNORE": BankConfig(
            "GLOBAL-IGNORE", 1.0, suppresses={BankConfig.ALL_BANKS}
        ),
    }


def test_signal_rows(cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path) -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    rows = tmp_path / "rows.txt"
    # Each row is its own content, also when their signal types differ
    rows.write_text(f"pdq {A_PDQ}\nvideo_md5 {md5}\npdq {B_PDQ}\n")
    ids = ["GLOBAL-IGNORE 1", "GLOBAL-IGNORE 2", "GLOBAL-IGNORE 3"]
    cli.assert_cli_output(("ignore", "-g", str(rows)), ids)
    assert _bank_content(cli, "1") == f"pdq {A_PDQ}\n"
    assert _bank_content(cli, "2") == f"video_md5 {md5}\n"
    assert _bank_content(cli, "3") == f"pdq {B_PDQ}\n"

    # They're already in the bank
    cli.assert_cli_output(("ignore", "-g", str(rows)), ids)
    cli.assert_cli_output(("ignore", "-g", "-S", "pdq", A_PDQ, B_PDQ), [ids[0], ids[2]])


def test_content_with_more_signals_than_banked(
    cli: ThreatExchangeCLIE2eHelper,
) -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"

    def add_history(signals: dict[str, str]) -> str:
        record = SignalQueryHistoryRecord("file", "a", signals)
        open_history_store(cli._state_dir).append(record)
        return f"m{record.id}"

    cli.assert_cli_output(("ignore", "-g", "pdq", A_PDQ), "GLOBAL-IGNORE 1")
    both = add_history({"pdq": A_PDQ, "video_md5": md5})
    cli.assert_cli_output(("ignore", "-g", both), "GLOBAL-IGNORE 2")
    assert _bank_content(cli, "2") == f"pdq {A_PDQ}\nvideo_md5 {md5}\n"
    # Content with all of the signals is already in the bank
    cli.assert_cli_output(("ignore", "-g", both), "GLOBAL-IGNORE 2")
    cli.assert_cli_output(("ignore", "-g", "video_md5", md5), "GLOBAL-IGNORE 2")


def test_bad_inputs(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.assert_cli_usage_error(("ignore", "-g", "pdq", "nothex"), "not a valid hash")
    cli.assert_cli_usage_error(("ignore", "-g", "--", "text"), "No signals")
    cli.assert_cli_usage_error(("ignore", "-g", "no_such_file"), "No such file")
    cli.assert_cli_usage_error(())
    assert _bank_content(cli) == ""


def test_match_history_id(
    cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _add_exchange(cli, tmp_path, "EX", PHOTO_PDQ)
    _fetch(cli)
    capsys.readouterr()
    cli.cli_call("tx", "match", PHOTO)
    history_id = capsys.readouterr().err.split()[-1]
    assert history_id.startswith("m")

    # Content ids 1-2 are the fetched content of EX
    cli.assert_cli_output(
        ("confirmed", "--bank", history_id),
        [f"EX {PHOTO_KEY} POSITIVE_CLASS", "EX-CONFIRMED 3"],
    )
    assert _bank_content(cli, "3") == f"pdq {PHOTO_PDQ}\n"


def test_opinions(cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path) -> None:
    _add_exchange(cli, tmp_path, "EX", A_PDQ, B_PDQ)
    _add_exchange(cli, tmp_path, "OTHER", A_PDQ)
    _fetch(cli)

    # A near match, which is an opinion of the record it matched
    near = "b" + A_PDQ[1:]
    cli.assert_cli_output(
        ("ignore", "-e", "EX", "pdq", near), f'EX ["pdq", "{A_PDQ}"] NEGATIVE_CLASS'
    )
    local = _opinion(cli, "EX", A_PDQ)
    assert local.opinion == "NEGATIVE_CLASS"
    assert local.opinion_signal_types == ["pdq"]
    assert not local.opinion_synced
    assert _opinion(cli, "EX", B_PDQ).opinion is None
    assert _opinion(cli, "OTHER", A_PDQ).opinion is None

    # It's kept by fetching, and can be changed
    _fetch(cli)
    assert _opinion(cli, "EX", A_PDQ) == local
    cli.cli_call("confirmed", "pdq", A_PDQ)
    assert _opinion(cli, "EX", A_PDQ).opinion == "POSITIVE_CLASS"
    assert _opinion(cli, "OTHER", A_PDQ).opinion == "POSITIVE_CLASS"


def test_relabel_after_ignoring(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "EX", A_PDQ)
    _fetch(cli)
    cli.cli_call("ignore", "--bank", "pdq", A_PDQ)
    cli.cli_call("ignore", "--global", "pdq", A_PDQ)
    # The matches in the ignore banks aren't exchange records
    cli.assert_cli_output(
        ("confirmed", "pdq", A_PDQ), f'EX ["pdq", "{A_PDQ}"] POSITIVE_CLASS'
    )


def test_global_ignore_stores_no_opinion(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "EX", A_PDQ)
    _fetch(cli)
    cli.assert_cli_output(("ignore", "--global", "pdq", A_PDQ), "GLOBAL-IGNORE 3")
    assert _opinion(cli, "EX", A_PDQ).opinion is None


def test_bank_matching_settings_apply(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "OFF", A_PDQ)
    _add_exchange(cli, tmp_path, "ON", A_PDQ)
    _fetch(cli)
    _store(cli).bank_update(BankConfig("OFF", 0.0))
    cli.assert_cli_output(
        ("confirmed", "pdq", A_PDQ), f'ON ["pdq", "{A_PDQ}"] POSITIVE_CLASS'
    )
    cli.assert_cli_usage_error(
        ("confirmed", "-e", "OFF", "pdq", A_PDQ), "No exchange matches"
    )


def test_fetch_hint(cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path) -> None:
    args = ("confirmed", "pdq", B_PDQ)
    _add_exchange(cli, tmp_path, "EX", A_PDQ)
    cli.assert_cli_usage_error(args, "need to fetch")
    _fetch(cli)
    cli.assert_cli_usage_error(args, "No exchange matches signal value$")
    _add_exchange(cli, tmp_path, "NEW", A_PDQ)
    cli.assert_cli_usage_error(args, "need to fetch")
    cli.assert_cli_usage_error((*args[:1], "-e", "EX", *args[1:]), "signal value$")


def test_labeled_content_matches_without_rebuild(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "EX", A_PDQ)
    _fetch(cli)
    match_before = cli.cli_call("tx", "match", "pdq", A_PDQ)
    assert "EX" in match_before

    # Content ids 1-2 are the fetched content of EX
    cli.assert_cli_output(
        ("ignore", "--bank", "pdq", A_PDQ),
        [f'EX ["pdq", "{A_PDQ}"] NEGATIVE_CLASS', "EX-IGNORE 3"],
    )
    settings = _settings(cli)
    classifier = SignalTypeMatchClassifier(
        settings.signal_types, settings.content_types, settings.indices, settings.banks
    )
    signal = PdqSignal.fromStr(A_PDQ)
    assert classifier.match_signals([signal]).labels == {}
    assert set(classifier.match_signals([signal], apply_ignore_banks=False).labels) == {
        "EX",
        "EX-IGNORE",
    }
    # tx match applies ignore banks too
    assert cli.cli_call("tx", "match", "pdq", A_PDQ) == ""

    # Once per bank, and found through the index after it's reloaded
    cli.assert_cli_output(
        ("ignore", "--bank", "pdq", A_PDQ),
        [f'EX ["pdq", "{A_PDQ}"] NEGATIVE_CLASS', "EX-IGNORE 3"],
    )
    cli.assert_cli_output(
        ("confirmed", "--bank", "pdq", A_PDQ),
        [f'EX ["pdq", "{A_PDQ}"] POSITIVE_CLASS', "EX-CONFIRMED 4"],
    )
    # A near match isn't the same content
    near = "b" + A_PDQ[1:]
    cli.assert_cli_output(
        ("ignore", "--bank", "pdq", near),
        [f'EX ["pdq", "{A_PDQ}"] NEGATIVE_CLASS', "EX-IGNORE 5"],
    )
    assert _label_bank_content(cli) == (
        f"3 EX-IGNORE pdq {A_PDQ}\n4 EX-CONFIRMED pdq {A_PDQ}\n5 EX-IGNORE pdq {near}\n"
    )

    # The index is as a rebuild leaves it
    current = _settings(cli).indices.get_current_signal_type_index(PdqSignal)
    cli.cli_call("tx", "dataset", "rebuild-indices")
    rebuilt = _settings(cli).indices.get_current_signal_type_index(PdqSignal)
    assert current is not None and rebuilt is not None
    assert current.checkpoint.last_item_id == 5
    assert rebuilt.checkpoint == current.checkpoint


def test_label_creates_missing_index(cli: ThreatExchangeCLIE2eHelper) -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    # The same content twice in one command, before the index has it
    cli.assert_cli_output(
        ("ignore", "-g", "-S", "video_md5", md5, md5),
        ["GLOBAL-IGNORE 1", "GLOBAL-IGNORE 1"],
    )
    cli.assert_cli_output(("ignore", "-g", "video_md5", md5), "GLOBAL-IGNORE 1")
    current = _settings(cli).indices.get_current_signal_type_index(VideoMD5Signal)
    assert current is not None
    assert [m.metadata for m in current.index.query(md5)] == [1]
