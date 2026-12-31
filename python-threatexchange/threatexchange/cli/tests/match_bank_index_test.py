# Copyright (c) Meta Platforms, Inc. and affiliates.

"""`tx match` on the bank content indices, with what can disable a match"""

import dataclasses
import pathlib

import pytest

from threatexchange.cli.cli_config import CLISettings, CliState
from threatexchange.cli.main import _get_settings
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.storage.interfaces import BankConfig, SignalTypeConfig

PHOTO = str(
    pathlib.Path(__file__).parent.parent.parent / "tests/hashing/resources/sample-b.jpg"
)
PHOTO_PDQ = "f8f8f0cee0f4a84f06370a22038f63f0b36e2ed596621e1d33e6b39c4e9c9b22"

A_PDQ = "a" * 64
# A PDQ index with only one hash doesn't match after it's saved and loaded,
# so exchanges also get a hash that matches nothing here.
OTHER_PDQ = "0" * 64


def _add_exchange(
    cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    name: str,
    pdq: str = A_PDQ,
) -> None:
    file = tmp_path / f"{name}.txt"
    file.write_text(f"pdq {pdq}\npdq {OTHER_PDQ}\n")
    cli.cli_call("config", "collab", "edit", "local_file", "-C", name, f"--file={file}")


def _settings(cli: ThreatExchangeCLIE2eHelper) -> CLISettings:
    state_dir = cli._state_dir
    return _get_settings(CliState([], state_dir).get_persistent_config(), state_dir)[0]


def _matches(cli: ThreatExchangeCLIE2eHelper) -> str:
    return cli.cli_call("match", "pdq", A_PDQ)


def test_matches_every_exchange_once(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    for name in ("EX_B", "EX_A"):
        _add_exchange(te_cli, tmp_path, name)
    te_cli.cli_call("fetch")
    assert not list((te_cli._state_dir / "index").glob("*.index"))
    # Exchanges in the order they're stored in, as the legacy index had them
    order = list(_settings(te_cli).exchanges.exchanges_get())
    assert _matches(te_cli) == "".join(
        f"pdq 0 ({name}) INVESTIGATION_SEED\n" for name in order
    )
    assert te_cli.cli_call("match", "-A", "pdq", A_PDQ) == _matches(te_cli)


def test_disabled_bank_and_content_do_not_match(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(te_cli, tmp_path, "EX")
    te_cli.cli_call("fetch")
    settings = _settings(te_cli)
    banks = settings.banks
    banks.bank_update(BankConfig("EX", 0.0))
    settings.commit()
    assert _matches(te_cli) == ""
    banks.bank_update(BankConfig("EX", 1.0))
    settings.commit()
    assert _matches(te_cli) == "pdq 0 (EX) INVESTIGATION_SEED\n"

    # A list: the db can't be opened again while bank_yield_content has it open
    (content_id,) = [
        i.bank_content_id
        for i in banks.bank_yield_content(PdqSignal)
        if i.signal_val == A_PDQ
    ]
    (content,) = banks.bank_content_get([content_id])
    banks.bank_content_update(
        dataclasses.replace(content, disable_until_ts=content.DISABLED)
    )
    settings.commit()
    assert _matches(te_cli) == ""


def _set_pdq_ratio(cli: ThreatExchangeCLIE2eHelper, ratio: float) -> None:
    _settings(cli).signal_types.create_or_update_signal_type_override("pdq", ratio)


def _use_legacy_index(cli: ThreatExchangeCLIE2eHelper, *pdqs: str) -> None:
    """Replace the PDQ index with one as earlier versions built it"""
    settings = _settings(cli)
    (cli._state_dir / "index" / "pdq.index2").unlink()
    settings.legacy_index.store(
        PdqSignal,
        PdqSignal.get_index_cls().build(
            (pdq, [("EX", "INVESTIGATION_SEED")]) for pdq in (*pdqs, OTHER_PDQ)
        ),
    )


@pytest.mark.parametrize("legacy", [False, True])
def test_disabled_signal_type_does_not_match(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    legacy: bool,
) -> None:
    _add_exchange(te_cli, tmp_path, "EX", PHOTO_PDQ)
    te_cli.cli_call("fetch")
    if legacy:
        _use_legacy_index(te_cli, PHOTO_PDQ)
    calls = (
        ("match", PHOTO),
        ("match", "-S", "pdq", PHOTO),
        ("match", "pdq", PHOTO_PDQ),
        ("match", "-S", "pdq", "-H", "--", PHOTO_PDQ),
        ("match", "--rotations", PHOTO),
    )
    for call in calls:
        assert "pdq" in te_cli.cli_call(*call), call

    _set_pdq_ratio(te_cli, 0.0)
    for call in calls:
        capsys.readouterr()
        assert te_cli.cli_call(*call) == "", call
        err = capsys.readouterr().err
        assert "Disabled signal types: pdq\n" in err, call
        assert "No data to match against" not in err, call

    _set_pdq_ratio(te_cli, 1.0)
    for call in calls:
        assert "pdq" in te_cli.cli_call(*call), call


def test_disabled_signal_type_in_classify_and_label(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(te_cli, tmp_path, "EX", PHOTO_PDQ)
    te_cli.cli_call("fetch")
    assert "EX(pdq:0)" in te_cli.cli_call("classify", PHOTO)

    _set_pdq_ratio(te_cli, 0.0)
    assert "EX" not in te_cli.cli_call("classify", PHOTO)
    te_cli.assert_cli_usage_error(("label", "confirmed", PHOTO), "No exchange matches")


@pytest.mark.parametrize("legacy", [False, True])
def test_signal_type_ratio(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path, legacy: bool
) -> None:
    config = SignalTypeConfig(0.5, PdqSignal)
    # Far apart, so that each only matches itself
    pdqs = [c * 64 for c in "123456789abcde"]
    used = [p for p in pdqs if config.enabled_for_signal(p)]
    assert 0 < len(used) < len(pdqs)

    file = tmp_path / "EX.txt"
    file.write_text("".join(f"pdq {p}\n" for p in pdqs))
    te_cli.cli_call(
        "config", "collab", "edit", "local_file", "-C", "EX", f"--file={file}"
    )
    te_cli.cli_call("fetch")
    if legacy:
        _use_legacy_index(te_cli, *pdqs)
    _set_pdq_ratio(te_cli, 0.5)
    for pdq in pdqs:
        assert bool(te_cli.cli_call("match", "pdq", pdq)) == (pdq in used)
