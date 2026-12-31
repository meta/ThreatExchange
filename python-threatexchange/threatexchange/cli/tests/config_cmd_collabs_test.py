# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import pathlib

import pytest
from threatexchange.cli.storage import sqlite_db
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.clients.ncmec.hash_api import NCMECEnvironment
from threatexchange.exchanges.write_api_mixins import SHARE_SETTINGS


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


def test_required_arguments_are_optional_when_editing(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    filename = str(tmp_path / "signals.txt")
    needs_filename = "required with --create: --filename"
    cli.assert_cli_usage_error(("edit", "local_file", "-C", "EX"), needs_filename)
    cli.assert_cli_output(("list",), "")
    # Forgetting --create, or a typo in the name, isn't about the arguments
    cli.assert_cli_usage_error(
        ("edit", "local_file", "EX", "--share-matched"), "no such config"
    )

    cli.cli_call("edit", "local_file", "-C", "EX", f"--filename={filename}")
    before = json.loads(cli.cli_call("print", "EX"))
    cli.cli_call("edit", "local_file", "EX", "--share-matched")
    after = json.loads(cli.cli_call("print", "EX"))
    assert after == {**before, "share_matched": True}
    assert after["filename"] == filename


def test_missing_required_arguments_are_all_listed(
    cli: ThreatExchangeCLIE2eHelper,
) -> None:
    cli.cli_call(
        "tx", "config", "extensions", "add", "threatexchange.cli.tests.fake_extension"
    )
    cli.assert_cli_usage_error(
        ("edit", "fake", "-C", "FAKE", "--an-int=0"),
        "--create: --a-str, --a-list, --a-set, --an-enum$",
    )


def test_json_still_needs_required_arguments(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    file_arg = f"--filename={tmp_path / 'signals.txt'}"
    cli.cli_call("edit", "local_file", "-C", "EX", file_arg)
    printed = cli.cli_call("print", "EX")
    cli.assert_cli_usage_error(
        ("edit", "local_file", "--json", printed), "required with --json: --filename"
    )
    cli.cli_call("edit", "local_file", file_arg, "--json", printed)


def test_editing_collab(cli: ThreatExchangeCLIE2eHelper) -> None:
    name = "COLLAB_NAME"
    expected = """
{
  "name": "COLLAB_NAME",
  "api": "ncmec",
  "enabled": true,
  "share_matched": false,
  "share_uploads": false,
  "share_upvotes": false,
  "share_downvotes": false,
  "environment": "%s",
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
  "name": "FAKE",
  "api": "fake",
  "enabled": true,
  "share_matched": false,
  "share_uploads": false,
  "share_upvotes": false,
  "share_downvotes": false,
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


@pytest.mark.parametrize("field", SHARE_SETTINGS)
def test_sharing_flag(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path, field: str
) -> None:
    flag = "--" + field.replace("_", "-")

    def shared() -> bool:
        return json.loads(cli.cli_call("print", "EX"))[field]

    file_arg = f"--filename={tmp_path / 'signals.txt'}"
    cli.cli_call("edit", "local_file", "-C", "EX", file_arg)
    assert shared() is False  # Off by default
    cli.cli_call("edit", "local_file", "EX", file_arg, flag)
    assert shared() is True
    # Other edits keep it
    cli.cli_call("edit", "local_file", "EX", file_arg, "--signal-type=raw_text")
    assert shared() is True
    # 0 is false (a plain type=bool flag would read it as true)
    cli.cli_call("edit", "local_file", "EX", file_arg, f"{flag}=0")
    assert shared() is False
    cli.cli_call("edit", "local_file", "EX", file_arg, f"{flag}=1")
    assert shared() is True
    cli.assert_cli_usage_error(("edit", "local_file", "EX", file_arg, f"{flag}=2"))

    # print -> --json round-trips it
    printed = cli.cli_call("print", "EX")
    cli.cli_call("delete", "EX")
    cli.cli_call("edit", "local_file", "-C", file_arg, "--json", printed)
    assert shared() is True


def test_sharing_flags_are_independent(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    file_arg = f"--filename={tmp_path / 'signals.txt'}"
    cli.cli_call("edit", "local_file", "-C", "EX", file_arg)
    for field in SHARE_SETTINGS:
        flag = "--" + field.replace("_", "-")
        cli.cli_call("edit", "local_file", "EX", file_arg, flag)
        printed = json.loads(cli.cli_call("print", "EX"))
        assert [f for f in SHARE_SETTINGS if printed[f]] == [field]
        cli.cli_call("edit", "local_file", "EX", file_arg, f"{flag}=0")


@pytest.mark.parametrize(
    "field,refusal",
    [
        ("share_matched", "can't share matches"),
        ("share_uploads", "can't take uploads"),
        ("share_upvotes", "can't take upvotes"),
        ("share_downvotes", "can't take downvotes"),
    ],
)
def test_sharing_needs_an_api_that_can(
    cli: ThreatExchangeCLIE2eHelper, field: str, refusal: str
) -> None:
    flag = "--" + field.replace("_", "-")
    env = f"--environment={NCMECEnvironment.test_NGO.name}"
    asks = json.dumps({"name": "EX", field: True})
    cli.assert_cli_usage_error(("edit", "ncmec", "-C", "EX", env, flag))
    cli.assert_cli_usage_error(("edit", "ncmec", "-C", env, "--json", asks), refusal)
    cli.assert_cli_output(("list",), "")
    cli.cli_call("edit", "ncmec", "-C", env, "--json", '{"name": "EX"}')
    cli.assert_cli_usage_error(("edit", "ncmec", env, "--json", asks), refusal)
    assert json.loads(cli.cli_call("print", "EX"))[field] is False


def test_config_without_sharing_fields_loads(
    cli: ThreatExchangeCLIE2eHelper, tmp_path: pathlib.Path
) -> None:
    """Configs saved before the sharing fields existed don't share"""
    cli.cli_call("edit", "local_file", "-C", "EX", f"--filename={tmp_path / 'f'}")
    db = sqlite_db.connect(cli._state_dir / sqlite_db.DB_FILENAME)
    db.execute(
        "UPDATE exchange SET config = json_remove(config"
        + "".join(f", '$.{field}'" for field in SHARE_SETTINGS)
        + ")"
    )
    db.commit()

    printed = json.loads(cli.cli_call("print", "EX"))
    assert {field: printed[field] for field in SHARE_SETTINGS} == {
        field: False for field in SHARE_SETTINGS
    }
