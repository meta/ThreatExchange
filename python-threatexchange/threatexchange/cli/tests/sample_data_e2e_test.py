# Copyright (c) Meta Platforms, Inc. and affiliates.

import pytest

from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    ThreatExchangeCLIE2eTest,
    te_cli,
)
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal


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

    def test_no_labeling(self):
        """You can't label for the sample, which isn't a configured exchange"""
        self.cli_call("fetch")
        sample_pdq = PdqSignal.get_examples()[0]
        assert "(SAMPLE_SIGNALS)" in self.cli_call("match", "pdq", sample_pdq)
        self.assert_cli_usage_error(
            ("label", "confirmed", "--bank", "pdq", sample_pdq), "No exchange matches"
        )


def test_sample_is_only_announced_when_used(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    notice = "so using the sample one against sample data"
    te_cli.assert_cli_output(("config", "collab", "list"), "")
    te_cli.assert_cli_usage_error(("config", "collab", "print", "SAMPLE_SIGNALS"))
    assert notice not in capsys.readouterr().err

    # Dataset stats checks fetched state, auto-fetches, then reads the sample.
    for _ in range(2):
        assert "url: 1" in te_cli.cli_call("dataset", "stats")
        assert capsys.readouterr().err.count(notice) == 1
