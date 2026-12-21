# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib

import pytest

from threatexchange.cli import bank_names
from threatexchange.cli.demo_mode import make_demo_collab
from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
)
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    ThreatExchangeCLIE2eTest,
    te_cli,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.storage.interfaces import BankConfig


class SampleDataE2ETest(ThreatExchangeCLIE2eTest):
    """
    The CLI should demonstrate functionality with only sample data.
    """

    MATCHES_ONE = RawTextSignal.get_examples()[0]
    MATCHES_TWO = RawTextSignal.get_examples()[-1]

    def test_direct_to_match(self):
        """The classic first use of the CLI"""
        self.assert_cli_output(
            ("match", "text", "--", self.MATCHES_ONE),
            "raw_text 100% (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )

    def test_sequential_to_match(self):
        """Same as the classic first use, broken to component parts"""
        self.cli_call("fetch")
        self.cli_call("dataset", "rebuild-indices")
        self.assert_cli_output(
            ("match", "text", "--", self.MATCHES_ONE),
            "raw_text 100% (SAMPLE_SIGNALS) INVESTIGATION_SEED",
        )

    def test_multiple_match(self):
        """Matches should be able to hit multiple types"""
        self.assert_cli_output(
            ("match", "text", "--", self.MATCHES_TWO),
            "\n".join(
                (
                    "raw_text 100% (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                    "trend_query - (SAMPLE_SIGNALS) INVESTIGATION_SEED",
                ),
            ),
        )


def test_demo_mode(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Without collaborations, the sample is configured, until a real one is"""
    entering = "entering demo mode"
    in_demo = "In demo mode"
    leaving = "Leaving demo mode"
    sample_pdq = PdqSignal.get_examples()[0]
    demo_collab = f"{StaticSampleSignalExchangeAPI.get_name()} SAMPLE_SIGNALS"

    # Only commands that need a collaboration enter demo mode
    te_cli.assert_cli_output(("config", "collab", "list"), "")
    te_cli.assert_cli_usage_error(("config", "collab", "print", "SAMPLE_SIGNALS"))
    assert entering not in capsys.readouterr().err

    # Dataset stats checks fetched state, auto-fetches, then reads the sample.
    assert "url: 1" in te_cli.cli_call("dataset", "stats")
    assert capsys.readouterr().err.count(entering) == 1
    te_cli.assert_cli_output(("config", "collab", "list"), demo_collab)
    assert "url: 1" in te_cli.cli_call("dataset", "stats")
    assert capsys.readouterr().err.count(in_demo) == 1

    # The sample is a real exchange, with a bank of what was fetched, and labels
    assert te_cli.cli_call("bank", "list") == "SAMPLE_SIGNALS\n"
    assert f"SAMPLE_SIGNALS pdq {sample_pdq}" in te_cli.cli_call("bank", "content")
    assert "(SAMPLE_SIGNALS)" in te_cli.cli_call("match", "pdq", sample_pdq)
    labeled = te_cli.cli_call("label", "confirmed", "--bank", "pdq", sample_pdq)
    assert f'SAMPLE_SIGNALS ["pdq", "{sample_pdq}"] POSITIVE_CLASS\n' in labeled
    assert labeled.splitlines()[-1].startswith("SAMPLE_SIGNALS-CONFIRMED ")
    te_cli.cli_call("label", "ignore", "--global", "pdq", sample_pdq)
    capsys.readouterr()

    # Creating a collaboration leaves demo mode, and deletes the sample's data
    file = tmp_path / "signals.txt"
    file.write_text(f"pdq {'a' * 64}\n")
    te_cli.cli_call(
        "config", "collab", "edit", "local_file", "-C", "REAL", f"--file={file}"
    )
    assert capsys.readouterr().err.count(leaving) == 1
    te_cli.assert_cli_output(("config", "collab", "list"), "local_file REAL")
    assert te_cli.cli_call("bank", "list") == "GLOBAL-IGNORE\nREAL\n"
    te_cli.cli_call("fetch")
    err = capsys.readouterr().err
    assert entering not in err and in_demo not in err
    assert "SAMPLE_SIGNALS" not in te_cli.cli_call("bank", "content")


def test_delete_collab_deletes_its_banks(tmp_path: pathlib.Path) -> None:
    """Deleting a collab deletes its label banks, but not others' or global ones"""
    store = FileExchangeAndBankStore([StaticSampleSignalExchangeAPI], tmp_path)
    store.collab_dir.mkdir()
    demo = make_demo_collab()
    other = CollaborationConfigBase(
        "OTHER", StaticSampleSignalExchangeAPI.get_name(), True
    )
    store.exchange_update(demo, create=True)
    # Creating beside the demo collab is allowed, the CLI leaves demo mode after
    store.exchange_update(other, create=True)
    for c in (demo, other):
        for bank in (bank_names.confirmed_bank_name(c), bank_names.ignore_bank_name(c)):
            store.bank_update(BankConfig(bank, 1.0), create=True)
    store.bank_update(BankConfig(bank_names.ignore_bank_name(None), 1.0), create=True)

    store.exchange_delete(demo.name)
    assert sorted(store.get_banks()) == [
        "GLOBAL-IGNORE",
        "OTHER",
        "OTHER-CONFIRMED",
        "OTHER-IGNORE",
    ]
    store.exchange_delete(other.name)
    assert list(store.get_banks()) == ["GLOBAL-IGNORE"]
