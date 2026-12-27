# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import pathlib

import pytest
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.clients.ncmec.hash_api import NCMECEnvironment


@pytest.fixture
def cli(
    te_cli: ThreatExchangeCLIE2eHelper,
) -> ThreatExchangeCLIE2eHelper:
    te_cli.COMMON_CALL_ARGS = ("config", "collab")
    return te_cli


def test_required_argument(cli: ThreatExchangeCLIE2eHelper) -> None:
    name = "A_CONFIG_NAME"
    cli.assert_cli_usage_error(("edit", "ncmec", "-C", name))
    cli.cli_call(
        "edit", "ncmec", "-C", name, f"--environment={NCMECEnvironment.test_NGO.name}"
    )
    cli.assert_cli_output((), expected_output=f"ncmec {name}")  # Defaults to list
    cli.assert_cli_output(("list",), expected_output=f"ncmec {name}")


def test_editing_collab(cli: ThreatExchangeCLIE2eHelper) -> None:
    name = "COLLAB_NAME"
    expected = """
{
  "environment": "%s",
  "name": "COLLAB_NAME",
  "api": "ncmec",
  "enabled": true,
  "share_matched": false,
  "only_esp_ids": []
}
    """.strip()
    cli.cli_call(
        "edit",
        "ncmec",
        "-C",
        name,
        f"--environment={NCMECEnvironment.test_NGO.name}",
    )
    cli.assert_cli_output(["print", name], expected % NCMECEnvironment.test_NGO.value)
    cli.cli_call(
        "edit",
        "ncmec",
        name,
        f"--environment={NCMECEnvironment.test_Exploitative.name}",
    )

    cli.assert_cli_output(
        ["print", name], expected % NCMECEnvironment.test_Exploitative.value
    )
    cli.cli_call("delete", name)
    cli.assert_cli_output(["list"], "")
    cli.assert_cli_usage_error(["print", name], "No such collab")


def test_complex_types(cli: ThreatExchangeCLIE2eHelper) -> None:
    cli.cli_call(
        "tx",
        "config",
        "extensions",
        "add",
        "threatexchange.cli.tests.fake_extension",
    )
    cli.cli_call(
        "edit",
        "fake",
        "FAKE",
        "--an-int=1",
        "--a-str=a",
        "--an-enum=OPTION_A",
        "--a-list=1,2,3",
        "--a-set=3,2",
        "--create",
    )
    expected = """
{
  "an_int": 1,
  "a_str": "a",
  "a_list": [
    "1",
    "2",
    "3"
  ],
  "a_set": [
    2,
    3
  ],
  "an_enum": "a",
  "name": "FAKE",
  "api": "fake",
  "enabled": true,
  "share_matched": false,
  "optional": null
}
    """.strip()
    cli.assert_cli_output(["print", "FAKE"], expected)


@pytest.mark.parametrize("name", ["lower", "WITH SPACE", "WITH-DASH", "", "GLOBAL"])
def test_create_rejects_bad_names(cli: ThreatExchangeCLIE2eHelper, name: str) -> None:
    cli.assert_cli_usage_error(
        (
            "edit",
            "ncmec",
            "-C",
            name,
            f"--environment={NCMECEnvironment.test_NGO.name}",
        )
    )
    cli.assert_cli_output(("list",), "")


def test_local_file_rejects_malformed_files(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    good = tmp_path / "good.txt"
    good.write_text("raw_text a\n")
    bad = tmp_path / "bad.txt"
    bad.write_text("raw_text a\n")
    (tmp_path / "bad.txt.feedback").write_text("raw_text a SEEN\n")

    cli.assert_cli_usage_error(
        ("edit", "local_file", "-C", "EX", f"--filename={bad}"), "bad.txt.feedback:1"
    )
    cli.assert_cli_output(("list",), "")
    # Missing files are fine
    cli.cli_call("edit", "local_file", "-C", "EX", f"--filename={tmp_path / 'new'}")
    # Edits are checked too
    cli.cli_call("edit", "local_file", "EX", f"--filename={good}")
    cli.assert_cli_usage_error(
        ("edit", "local_file", "EX", f"--filename={bad}"), "bad.txt.feedback:1"
    )
    assert f'"filename": "{good}"' in cli.cli_call("print", "EX")


def test_share_matched(cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path) -> None:
    def shared() -> bool:
        return json.loads(cli.cli_call("print", "EX"))["share_matched"]

    file_arg = f"--filename={tmp_path / 'signals.txt'}"
    cli.cli_call("edit", "local_file", "-C", "EX", file_arg)
    assert shared() is False  # Off by default
    cli.cli_call("edit", "local_file", "EX", file_arg, "--share-matched")
    assert shared() is True
    # Other edits keep it
    cli.cli_call("edit", "local_file", "EX", file_arg, "--signal-type=raw_text")
    assert shared() is True
    # 0 is false (a plain type=bool flag would read it as true)
    cli.cli_call("edit", "local_file", "EX", file_arg, "--share-matched=0")
    assert shared() is False
    cli.cli_call("edit", "local_file", "EX", file_arg, "--share-matched=1")
    assert shared() is True
    cli.assert_cli_usage_error(
        ("edit", "local_file", "EX", file_arg, "--share-matched=2")
    )

    # print -> --json round-trips it
    printed = cli.cli_call("print", "EX")
    cli.cli_call("delete", "EX")
    cli.cli_call("edit", "local_file", "-C", file_arg, "--json", printed)
    assert shared() is True


def test_share_matched_needs_an_api_that_can(cli: ThreatExchangeCLIE2eHelper) -> None:
    env = f"--environment={NCMECEnvironment.test_NGO.name}"
    cli.assert_cli_usage_error(("edit", "ncmec", "-C", "EX", env, "--share-matched"))
    cli.assert_cli_usage_error(
        ("edit", "ncmec", "-C", env, "--json", '{"name": "EX", "share_matched": true}'),
        "can't share matches",
    )
    cli.assert_cli_output(("list",), "")
    cli.cli_call("edit", "ncmec", "-C", env, "--json", '{"name": "EX"}')
    cli.assert_cli_usage_error(
        ("edit", "ncmec", env, "--json", '{"name": "EX", "share_matched": true}'),
        "can't share matches",
    )
    assert json.loads(cli.cli_call("print", "EX"))["share_matched"] is False


def test_config_without_share_matched_loads(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    """Configs saved before share_matched existed don't share matches"""
    cli.cli_call("edit", "local_file", "-C", "EX", f"--filename={tmp_path / 'f'}")
    path = cli._state_dir / "collab_configs" / "EX.json"
    saved = json.loads(path.read_text())
    del saved["share_matched"]
    path.write_text(json.dumps(saved))

    assert json.loads(cli.cli_call("print", "EX"))["share_matched"] is False
