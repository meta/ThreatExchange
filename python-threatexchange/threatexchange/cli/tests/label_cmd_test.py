# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib

import pytest

from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
)
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.storage.interfaces import BankConfig

PHOTO = str(
    pathlib.Path(__file__).parent.parent.parent / "tests/hashing/resources/sample-b.jpg"
)
PHOTO_PDQ = "f8f8f0cee0f4a84f06370a22038f63f0b36e2ed596621e1d33e6b39c4e9c9b22"
# A PDQ index with only one hash doesn't match after it's saved and loaded,
# so exchanges also get a hash that matches nothing here.
OTHER_PDQ = "0" * 64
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


def test_unknown_exchange(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.assert_cli_usage_error(("confirmed", "--bank", "--exchange=NOPE", PHOTO))


def test_bank_to_matched_exchanges(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "HAS_IT", PHOTO_PDQ)
    _add_exchange(cli, tmp_path, "ALSO", PHOTO_PDQ)
    _add_exchange(cli, tmp_path, "NOT_IT", A_PDQ)
    _fetch(cli)

    # Without --bank, matches are required, but nothing is recorded yet
    assert cli.cli_call("confirmed", PHOTO) == ""
    cli.assert_cli_usage_error(("confirmed", "pdq", B_PDQ), "No exchange matches")
    cli.assert_cli_usage_error(("confirmed", "-e", "NOT_IT", PHOTO), "No exchange")
    assert _label_bank_content(cli) == ""

    # Content ids 1-6 are the fetched content of the exchanges
    cli.assert_cli_output(
        ("ignore", "--bank", PHOTO), ["ALSO-IGNORE 7", "HAS_IT-IGNORE 8"]
    )
    cli.assert_cli_output(
        ("confirmed", "--bank", "-e", "HAS_IT", PHOTO), "HAS_IT-CONFIRMED 9"
    )
    # Nothing is added if any input doesn't match
    cli.assert_cli_usage_error(("confirmed", "--bank", PHOTO, "--", "x"))
    cli.assert_cli_usage_error(("confirmed", "--bank", "-S", "pdq", A_PDQ, B_PDQ))
    assert len(_label_bank_content(cli).splitlines()) == 3


def test_global_ignore(cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path) -> None:
    _add_exchange(cli, tmp_path, "EX")
    cli.assert_cli_output(("ignore", "--global", PHOTO), "GLOBAL-IGNORE 1")
    cli.assert_cli_output(("ignore", "-g", "--bank", PHOTO), "GLOBAL-IGNORE 2")
    cli.assert_cli_usage_error(("ignore", "--global", "-e", "EX", PHOTO), "--global")
    cli.assert_cli_usage_error(("confirmed", "--global", PHOTO))
    assert _bank_content(cli, "GLOBAL-IGNORE").count("GLOBAL-IGNORE") == 2


def test_label_banks_store_what_they_suppress(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(cli, tmp_path, "EX")
    cli.cli_call("ignore", "--global", PHOTO)
    cli.cli_call("ignore", "--bank", "-e", "EX", PHOTO)
    cli.cli_call("confirmed", "--bank", "-e", "EX", PHOTO)

    banks = FileExchangeAndBankStore([], tmp_path).get_banks()
    assert banks == {
        "EX": BankConfig("EX", 1.0),
        "EX-CONFIRMED": BankConfig("EX-CONFIRMED", 1.0),
        "EX-IGNORE": BankConfig("EX-IGNORE", 1.0, suppresses={"EX", "EX-CONFIRMED"}),
        "GLOBAL-IGNORE": BankConfig(
            "GLOBAL-IGNORE", 1.0, suppresses={BankConfig.ALL_BANKS}
        ),
    }


def test_signal_rows(
    cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    rows = tmp_path / "rows.txt"
    # A repeated signal type starts the next content
    rows.write_text(f"pdq {A_PDQ}\nvideo_md5 {md5}\npdq {B_PDQ}\n")
    cli.assert_cli_output(
        ("ignore", "-g", str(rows)), ["GLOBAL-IGNORE 1", "GLOBAL-IGNORE 2"]
    )
    assert _bank_content(cli, "1") == f"pdq {A_PDQ}\nvideo_md5 {md5}\n"
    assert _bank_content(cli, "2") == f"pdq {B_PDQ}\n"

    cli.assert_cli_output(
        ("ignore", "-g", "-S", "pdq", A_PDQ, B_PDQ),
        ["GLOBAL-IGNORE 3", "GLOBAL-IGNORE 4"],
    )
    cli.assert_cli_output(("ignore", "-g", "pdq", A_PDQ), "GLOBAL-IGNORE 5")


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
    cli.assert_cli_output(("confirmed", "--bank", history_id), "EX-CONFIRMED 3")
    assert _bank_content(cli, "3") == f"pdq {PHOTO_PDQ}\n"
