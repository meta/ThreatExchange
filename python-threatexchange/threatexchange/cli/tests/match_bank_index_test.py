# Copyright (c) Meta Platforms, Inc. and affiliates.

"""`tx match` on the bank content indices, with what can disable a match"""

import dataclasses
import pathlib

from threatexchange.cli import label_cmd
from threatexchange.cli.cli_config import CLISettings, CliState
from threatexchange.cli.main import _get_settings
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.storage.interfaces import BankConfig

A_PDQ = "a" * 64
# A PDQ index with only one hash doesn't match after it's saved and loaded,
# so exchanges also get a hash that matches nothing here.
OTHER_PDQ = "0" * 64


def _add_exchange(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path, name: str
) -> None:
    file = tmp_path / f"{name}.txt"
    file.write_text(f"pdq {A_PDQ}\npdq {OTHER_PDQ}\n")
    cli.cli_call("config", "collab", "edit", "local_file", "-C", name, f"--file={file}")


def _settings(cli: ThreatExchangeCLIE2eHelper) -> CLISettings:
    state_dir = cli._state_dir
    return _get_settings(CliState([], state_dir).get_persistent_config(), state_dir)[0]


def _set_enabled(cli: ThreatExchangeCLIE2eHelper, name: str, enabled: bool) -> None:
    exchanges = _settings(cli).exchanges
    collab = exchanges.exchange_get(name)
    assert collab is not None
    exchanges.exchange_update(dataclasses.replace(collab, enabled=enabled))


def _matches(cli: ThreatExchangeCLIE2eHelper) -> str:
    return cli.cli_call("match", "pdq", A_PDQ)


def _matching_banks(cli: ThreatExchangeCLIE2eHelper) -> set[str]:
    """What tx classify and tx label match"""
    settings = _settings(cli)
    signal = PdqSignal.fromStr(A_PDQ)
    labels = set(settings.make_bank_matcher().match_signals([signal]).labels)
    records = label_cmd._match_records(settings, {PdqSignal: A_PDQ}, None)
    assert {r.exchange.name for r in records} == labels
    return labels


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


def test_disabled_exchange_does_not_match(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(te_cli, tmp_path, "EX")
    _add_exchange(te_cli, tmp_path, "ON")
    te_cli.cli_call("fetch")
    assert _matching_banks(te_cli) == {"EX", "ON"}

    # Immediately, with the index built while it was enabled
    _set_enabled(te_cli, "EX", False)
    assert _matches(te_cli) == "pdq 0 (ON) INVESTIGATION_SEED\n"
    assert _matching_banks(te_cli) == {"ON"}
    te_cli.cli_call("dataset", "rebuild-indices")
    assert _matches(te_cli) == "pdq 0 (ON) INVESTIGATION_SEED\n"
    assert _matching_banks(te_cli) == {"ON"}

    _set_enabled(te_cli, "EX", True)
    te_cli.cli_call("dataset", "rebuild-indices")
    assert "(EX)" in _matches(te_cli)
    assert _matching_banks(te_cli) == {"EX", "ON"}


def test_disabled_bank_and_content_do_not_match(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    _add_exchange(te_cli, tmp_path, "EX")
    te_cli.cli_call("fetch")
    banks = _settings(te_cli).banks
    banks.bank_update(BankConfig("EX", 0.0))
    assert _matches(te_cli) == ""
    banks.bank_update(BankConfig("EX", 1.0))
    assert _matches(te_cli) == "pdq 0 (EX) INVESTIGATION_SEED\n"

    (content,) = [
        c
        for c in banks.bank_content_get(
            i.bank_content_id for i in banks.bank_yield_content(PdqSignal)
        )
        if banks.bank_content_get_signals([c.id])[c.id]["pdq"] == A_PDQ
    ]
    banks.bank_content_update(
        dataclasses.replace(content, disable_until_ts=content.DISABLED)
    )
    assert _matches(te_cli) == ""
