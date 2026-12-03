# Copyright (c) Meta Platforms, Inc. and affiliates.

import argparse
from pathlib import Path

import pytest

from threatexchange.cli.cli_config import CLiConfig
from threatexchange.cli.command_base import Command
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.main import _get_settings


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        (None, ""),
        (" \n  ", ""),
        (
            "\n    SHOW API and CLI details.\n\n    Long description.",
            "show API and CLI details",
        ),
        ("show API details", "show API details"),
        ("iPhone CLI help.", "iPhone CLI help"),
        ("Show help?", "show help?"),
        ("Show help...", "show help.."),
    ],
)
def test_get_help(doc: str | None, expected: str) -> None:
    class ExampleCommand(Command):
        pass

    ExampleCommand.__doc__ = doc

    assert ExampleCommand.get_help() == expected


def test_add_command_to_subparser_preserves_help_contract(tmp_path: Path) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    parser = argparse.ArgumentParser(prog="tx")
    fetch_parser = FetchCommand.add_command_to_subparser(
        settings, parser.add_subparsers()
    )

    summary = "download content from signal exchange APIs to disk"
    assert ["fetch", summary] in [
        line.split(maxsplit=1) for line in parser.format_help().splitlines()
    ]
    assert fetch_parser.description == FetchCommand.__doc__
    assert "Fetching is checkpointed" in fetch_parser.format_help()
    assert parser.parse_args(["fetch"]).command_cls is FetchCommand
