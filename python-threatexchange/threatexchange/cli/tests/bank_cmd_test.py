# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

import pytest

from threatexchange.cli.storage.file_collaboration_config_store import (
    FileCollaborationConfigStore,
)
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.storage.interfaces import BankConfig


def test_bank_list_empty(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    assert te_cli.cli_call("bank", "list") == ""


def test_bank_list_prints_names(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path
) -> None:
    for name in ("zebra", "apple orchard"):
        te_cli.cli_call(
            "config",
            "collab",
            "edit",
            "local_file",
            "--create",
            name,
            f"--filename={tmp_path / 'unused.txt'}",
        )

    assert te_cli.cli_call("bank", "list") == "apple orchard\nzebra\n"


def test_bank_list_escapes_line_breaks_and_backslashes(
    te_cli: ThreatExchangeCLIE2eHelper, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "apple\r\norchard\\north"
    monkeypatch.setattr(
        FileCollaborationConfigStore,
        "get_banks",
        lambda self: {name: BankConfig(name, 1.0)},
    )

    assert te_cli.cli_call("bank", "list") == r"apple\r\norchard\\north" + "\n"
