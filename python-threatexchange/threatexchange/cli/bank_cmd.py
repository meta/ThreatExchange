# Copyright (c) Meta Platforms, Inc. and affiliates.

from threatexchange.cli import command_base
from threatexchange.cli.cli_config import CLISettings


class BankListCommand(command_base.Command):
    """
    List bank names, one per line, escaping backslashes and line breaks.
    """

    @classmethod
    def get_name(cls) -> str:
        return "list"

    def execute(self, settings: CLISettings) -> None:
        for name in sorted(settings.banks.get_banks()):
            print(name.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n"))


class BankCommand(command_base.CommandWithSubcommands):
    """Inspect local banks."""

    _SUBCOMMANDS = [BankListCommand]
