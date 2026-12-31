# Copyright (c) Meta Platforms, Inc. and affiliates.

"""When the CLI commits its db, and importing collabs from before it had one"""

import json
import pathlib
import sqlite3
import typing as t
from unittest.mock import patch

import pytest

from threatexchange.cli import label_cmd
from threatexchange.cli.storage import sqlite_db
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    SqliteExchangeAndBankStore,
)
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI

PDQ_A, PDQ_B = "a" * 64, "5" * 64
LABEL = ("label", "confirmed", "--bank", "-e", "EX", "pdq")


def _query(cli: ThreatExchangeCLIE2eHelper, sql: str) -> t.List[t.Any]:
    db = sqlite_db.connect(cli._state_dir / sqlite_db.DB_FILENAME)
    return [row[0] for row in db.execute(sql).fetchall()]


@pytest.fixture
def cli(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> ThreatExchangeCLIE2eHelper:
    """With a fetched exchange"""
    file = tmp_path / "signals.txt"
    file.write_text(f"pdq {PDQ_A}\n")
    te_cli.cli_call(
        "config", "collab", "edit", "local_file", "-C", "EX", f"--file={file}"
    )
    te_cli.cli_call("fetch")
    return te_cli


def test_failed_command_stores_nothing(cli: ThreatExchangeCLIE2eHelper) -> None:
    with patch.object(
        SqliteExchangeAndBankStore, "bank_add_content", side_effect=OSError("boom")
    ):
        with pytest.raises(OSError):
            cli.cli_call(*LABEL, PDQ_A)
    # Neither the opinion nor the bank, which were both stored before it failed
    assert _query(cli, "SELECT opinion FROM exchange_record") == [None]
    assert _query(cli, "SELECT name FROM bank") == ["EX"]


def test_label_commits_before_writing_indices(cli: ThreatExchangeCLIE2eHelper) -> None:
    """Else a rollback gives an id that's in the index to other content"""
    with patch.object(
        label_cmd, "add_new_bank_content_to_index", side_effect=OSError("boom")
    ):
        with pytest.raises(OSError):
            cli.cli_call(*LABEL, PDQ_B)
    assert _query(cli, "SELECT id FROM bank_content ORDER BY id") == [1, 2]


def test_db_is_not_locked_while_fetching(cli: ThreatExchangeCLIE2eHelper) -> None:
    """Such as `tx label` running while a fetch waits on the network"""
    fetch_iter = LocalFileSignalExchangeAPI.fetch_iter

    def write_then_fetch(self: t.Any, *args: t.Any) -> t.Iterator[t.Any]:
        path = cli._state_dir / sqlite_db.DB_FILENAME
        other = sqlite3.connect(path, timeout=0)
        try:
            other.execute("INSERT INTO bank (name) VALUES ('OTHER')")
            other.commit()
        finally:
            other.close()
        yield from fetch_iter(self, *args)

    with patch.object(LocalFileSignalExchangeAPI, "fetch_iter", write_then_fetch):
        cli.cli_call("fetch")
    assert cli.cli_call("bank", "list") == "EX\nOTHER\n"


def test_imports_collab_configs_once(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    configs = tmp_path / "collab_configs"
    configs.mkdir()
    for name, api in (("Old", "sample"), ("Ext", "not_installed")):
        (configs / f"{name}.json").write_text(json.dumps({"name": name, "api": api}))
    (configs / "bad.json").write_text("{")

    assert te_cli.cli_call("config", "collab", "list") == "sample Old\n"
    # One whose extension isn't installed now is kept, in case it is later
    assert _query(te_cli, "SELECT name FROM exchange ORDER BY name") == ["Ext", "Old"]

    te_cli.cli_call("config", "collab", "delete", "Old")
    assert te_cli.cli_call("config", "collab", "list") == ""
    assert (configs / "Old.json").is_file()
