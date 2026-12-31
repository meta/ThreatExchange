# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import replace
from pathlib import Path

import pytest

from threatexchange.cli.storage.tests.store_test_helper import open_store
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    SqliteExchangeAndBankStore,
)
from threatexchange.cli.bank_cmd import _iter_content
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.storage.interfaces import BankConfig


def test_bank_list_empty(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    assert te_cli.cli_call("bank", "list") == ""


def test_bank_list_prints_names(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path
) -> None:
    for name in ("ZEBRA", "APPLE_ORCHARD"):
        te_cli.cli_call(
            "config",
            "collab",
            "edit",
            "local_file",
            "--create",
            name,
            f"--filename={tmp_path / 'unused.txt'}",
        )

    assert te_cli.cli_call("bank", "list") == "APPLE_ORCHARD\nZEBRA\n"


def test_bank_list_escapes_line_breaks_and_backslashes(
    te_cli: ThreatExchangeCLIE2eHelper, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "apple\r\norchard\\north"
    monkeypatch.setattr(
        SqliteExchangeAndBankStore,
        "get_banks",
        lambda self: {name: BankConfig(name, 1.0)},
    )

    assert te_cli.cli_call("bank", "list") == r"apple\r\norchard\\north" + "\n"


def test_bank_content(te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path) -> None:
    store = open_store([], tmp_path)
    for name in ("A", "B"):
        store.bank_update(BankConfig(name, 1.0), create=True)
    a = store.bank_add_content("A", {PdqSignal: "a" * 64, VideoMD5Signal: "f" * 32})
    b = store.bank_add_content("B", {PdqSignal: "b" * 64})
    (a_cfg,) = store.bank_content_get([a])
    store.bank_content_update(replace(a_cfg, disable_until_ts=0))

    all_content = [
        f"{a} A pdq {'a' * 64} (disabled)",
        f"{a} A video_md5 {'f' * 32} (disabled)",
        f"{b} B pdq {'b' * 64}",
    ]
    assert te_cli.cli_call("bank", "content").splitlines() == all_content
    assert te_cli.cli_call("bank", "content", "A").splitlines() == all_content[:2]
    assert te_cli.cli_call("bank", "content", "B").splitlines() == all_content[2:]
    assert te_cli.cli_call("bank", "content", str(a)) == (
        f"pdq {'a' * 64}\nvideo_md5 {'f' * 32}\n"
    )
    te_cli.assert_cli_usage_error(("bank", "content", "99"), "No bank content")
    te_cli.assert_cli_usage_error(("bank", "content", "C"), "No such bank")


def test_bank_content_lists_in_batches(tmp_path: Path) -> None:
    store = open_store([], tmp_path)
    store.bank_update(BankConfig("A", 1.0), create=True)
    ids = [
        store.bank_add_content("A", {PdqSignal: f"{i:064x}", VideoMD5Signal: "f" * 32})
        for i in range(5)
    ]
    listed = [(cfg.id, len(items)) for cfg, items in _iter_content(store, 2)]
    assert listed == [(i, 2) for i in ids]


def test_bank_edit(te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path) -> None:
    te_cli.cli_call(
        "config",
        "collab",
        "edit",
        "local_file",
        "--create",
        "C",
        f"--filename={tmp_path / 'unused.txt'}",
    )
    store = open_store([], tmp_path)
    store.bank_update(BankConfig("A", 1.0), create=True)

    te_cli.cli_call("bank", "edit", "A", "--disable")
    te_cli.cli_call("bank", "edit", "C", "--enabled-ratio", "0.25")
    assert store.get_banks() == {"A": BankConfig("A", 0.0), "C": BankConfig("C", 0.25)}
    te_cli.cli_call("bank", "edit", "A", "--enable")
    assert store.get_bank("A") == BankConfig("A", 1.0)

    # What an ignore bank suppresses is kept
    store.bank_update(BankConfig("I", 1.0, suppresses={"A"}), create=True)
    te_cli.cli_call("bank", "edit", "I", "--disable")
    assert store.get_bank("I") == BankConfig("I", 0.0, suppresses={"A"})

    te_cli.assert_cli_usage_error(("bank", "edit", "B", "--enable"), "No such bank")
    te_cli.assert_cli_usage_error(
        ("bank", "edit", "A", "--enabled-ratio", "2"), "between 0.0 and 1.0"
    )
    te_cli.assert_cli_usage_error(("bank", "edit", "A"))
    te_cli.assert_cli_usage_error(("bank", "edit", "A", "--enable", "--disable"))
    assert store.get_bank("A") == BankConfig("A", 1.0)
