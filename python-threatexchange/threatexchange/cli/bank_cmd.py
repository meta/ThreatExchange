# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

from threatexchange.cli import command_base
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.storage.interfaces import (
    BankContentConfig,
    BankContentIterationItem,
    IBankStore,
)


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


class BankContentCommand(command_base.Command):
    """
    Print the content of local banks.

    Given a content id, prints its signals as the hash command does, one
    "<signal type> <value>" per line, so they can be piped into match.

    Otherwise prints every signal of every content, or of only one bank,
    one "<id> <bank> <signal type> <value>" per line, adding " (disabled)"
    to disabled content. An argument of only digits is read as an id.
    """

    @classmethod
    def get_name(cls) -> str:
        return "content"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap) -> None:
        ap.add_argument("id_or_bank", nargs="?", metavar="ID_OR_BANK")

    def __init__(self, id_or_bank: t.Optional[str]) -> None:
        self.id_or_bank = id_or_bank

    def execute(self, settings: CLISettings) -> None:
        banks = settings.banks
        if self.id_or_bank is not None and self.id_or_bank.isdigit():
            content_id = int(self.id_or_bank)
            signals = banks.bank_content_get_signals([content_id]).get(content_id)
            if signals is None:
                raise CommandError(f"No bank content with id {content_id}", 2)
            for name, val in signals.items():
                print(name, val)
            return
        if self.id_or_bank is not None and banks.get_bank(self.id_or_bank) is None:
            raise CommandError(f"No such bank {self.id_or_bank!r}", 2)
        for config, items in _iter_content(banks):
            if self.id_or_bank not in (None, config.bank.name):
                continue
            disabled = "" if config.enabled else " (disabled)"
            for item in items:
                print(
                    config.id,
                    config.bank.name,
                    item.signal_type_name,
                    f"{item.signal_val}{disabled}",
                )


def _iter_content(
    banks: IBankStore, batch_size: int = 500
) -> t.Iterator[t.Tuple[BankContentConfig, t.List[BankContentIterationItem]]]:
    """Yield each content's config with its signals, looking configs up in batches"""
    pending: t.Dict[int, t.List[BankContentIterationItem]] = {}

    def flush() -> (
        t.Iterator[t.Tuple[BankContentConfig, t.List[BankContentIterationItem]]]
    ):
        for config in banks.bank_content_get(pending):
            yield config, pending[config.id]
        pending.clear()

    for item in banks.bank_yield_content():
        if item.bank_content_id not in pending and len(pending) >= batch_size:
            yield from flush()
        pending.setdefault(item.bank_content_id, []).append(item)
    yield from flush()


class BankCommand(command_base.CommandWithSubcommands):
    """Inspect local banks."""

    _SUBCOMMANDS = [BankListCommand, BankContentCommand]
