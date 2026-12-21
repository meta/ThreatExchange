# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Label command, for curating content you've confirmed or want to ignore.
"""

from argparse import ArgumentParser, ArgumentTypeError
import argparse
import typing as t

from threatexchange import common
from threatexchange.cli import bank_names, command_base
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.content_input import (
    ContentInput,
    parse_hash_rows,
    resolve_inputs,
    signal_types_for_content,
    validate_signal,
)
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.helpers import restore_dashdash
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import FileHasher, SignalType
from threatexchange.storage.interfaces import BankConfig

TSignals = t.Dict[t.Type[SignalType], str]


class _LabelCommandBase(command_base.Command):
    """Shared arguments and behavior of the label subcommands."""

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        ap.add_argument(
            "--exchange",
            "-e",
            metavar="NAME",
            type=lambda n: _exchange_type(n, settings),
            help="only label for this exchange (collaboration)",
        )
        ap.add_argument(
            "--bank",
            "-b",
            action="store_true",
            help="add the content to local banks",
        )
        ap.add_argument(
            "--only-signal",
            "-S",
            **common.argparse_choices_pre_type_kwargs(
                [s.get_name() for s in settings.get_all_signal_types()],
                settings.get_signal_type,
            ),
            help="limit to this signal type",
        )
        ap.add_argument(
            "--hashes",
            "-H",
            action="store_true",
            help="read the input as precomputed signals, as the match command does",
        )
        ap.add_argument(
            "inputs",
            nargs=argparse.REMAINDER,
            metavar="[content_type|signal_type] input",
            help="the same inputs as the match command takes",
        )

    def __init__(
        self,
        inputs: t.List[str],
        exchange: t.Optional[CollaborationConfigBase],
        bank: bool,
        only_signal: t.Optional[t.Type[SignalType]],
        hashes: bool,
    ) -> None:
        self.inputs = restore_dashdash(inputs)
        self.exchange = exchange
        self.bank = bank
        self.only_signal = only_signal
        self.as_hashes = hashes

    @staticmethod
    def _bank_for(exchange: CollaborationConfigBase) -> BankConfig:
        """The bank of an exchange for this label, as it should be created"""
        raise NotImplementedError

    def _fixed_banks(self) -> t.Optional[t.List[BankConfig]]:
        """The banks to add to, if they don't depend on matches"""
        if self.exchange is not None:
            return [self._bank_for(self.exchange)]
        return None

    def execute(self, settings: CLISettings) -> None:
        inputs = resolve_inputs(
            settings,
            self.inputs,
            only_signal=self.only_signal,
            as_hashes=self.as_hashes,
            verb="label",
        )
        contents = [c for inp in inputs for c in self._read_contents(settings, inp)]

        target_banks = self._fixed_banks() if self.bank else None
        if target_banks is not None:
            targets = [target_banks] * len(contents)
        else:
            targets = []
            matcher = _Matcher(settings, self.exchange)
            for source, signals in contents:
                exchanges = matcher.matched_exchanges(signals)
                if not exchanges:
                    hint = "" if settings.index.list() else ". Do you need to fetch?"
                    raise CommandError(f"No exchange matches {source}{hint}", 2)
                targets.append([self._bank_for(e) for e in exchanges])
            if not self.bank:
                # TODO: Record the label on the matched fetched data, which
                # first needs fetched data to be stored as bank content.
                return

        # TODO: Skip content already in the bank, using the content ids
        # matched by the index, once indices are built from bank content.
        for (_, signals), banks in zip(contents, targets):
            for bank in banks:
                if settings.banks.get_bank(bank.name) is None:
                    settings.banks.bank_update(bank, create=True)
                content_id = settings.banks.bank_add_content(bank.name, signals)
                print(bank.name, content_id)

    def _read_contents(
        self, settings: CLISettings, inp: ContentInput
    ) -> t.List[t.Tuple[str, TSignals]]:
        """
        Read the content items of one input, as (source, signals).

        Content is hashed by the same signal types as the hash command.
        Rows of signals are one item, unless a signal type repeats, which
        starts the next item, so a list of hashes is one item per hash.
        """
        source = _SOURCE_BY_KIND.get(inp.record.kind, inp.record.content_ref)
        ret: t.List[t.Tuple[str, TSignals]] = []
        if inp.path is None:
            source = f"m{inp.record.id}"
            recorded = inp.record.signal_type_name_to_signal
            ret.append(
                (
                    source,
                    {
                        s: validate_signal(s, recorded[s.get_name()], source)
                        for s in inp.hash_types
                        if s.get_name() in recorded
                    },
                )
            )
        elif inp.content_type is None:
            rows = parse_hash_rows(
                inp.path, inp.hash_types, strip_prefix=inp.strip_prefix
            )
            for s_type, val in rows:
                if not ret or s_type in ret[-1][1]:
                    ret.append((source, {}))
                ret[-1][1][s_type] = validate_signal(s_type, val, source)
        else:
            signals: TSignals = {}
            for s_type in signal_types_for_content(
                settings, inp.content_type, self.only_signal
            ):
                if issubclass(s_type, FileHasher):
                    hash = s_type.hash_from_file(inp.path)
                    if hash:
                        signals[s_type] = hash
            ret.append((source, signals))
        for source, signals in ret:
            if not signals:
                raise CommandError(f"No signals could be read from {source}", 2)
        return ret


# Names for inputs that were copied to temporary files
_SOURCE_BY_KIND = {"stdin": "stdin", "raw_text": "text", "raw_hash": "signal value"}


class _Matcher:
    """Find the exchanges that signals match, using the local indices"""

    def __init__(
        self, settings: CLISettings, only: t.Optional[CollaborationConfigBase]
    ) -> None:
        self._settings = settings
        self._only = only
        self._indices: t.Dict[t.Type[SignalType], t.Optional[SignalTypeIndex]] = {}

    def matched_exchanges(self, signals: TSignals) -> t.List[CollaborationConfigBase]:
        names: t.Set[str] = set()
        for s_type, val in signals.items():
            if s_type not in self._indices:
                self._indices[s_type] = self._settings.index.load(s_type)
            index = self._indices[s_type]
            if index is None:
                continue
            for match in index.query(val):
                names.update(collab for collab, _ in match.metadata)
        if self._only is not None:
            names &= {self._only.name}
        # Matches to collaborations that are no longer configured are skipped
        exchanges = (self._settings.exchanges.exchange_get(n) for n in sorted(names))
        return [e for e in exchanges if e is not None]


class LabelConfirmedCommand(_LabelCommandBase):
    """
    Confirm that content belongs in an exchange.

    With --bank, adds the content to the <EXCHANGE>-CONFIRMED bank of the
    --exchange, or of each exchange it matches, and prints "<bank> <id>"
    for each content added. Without --exchange, content must match.
    """

    @classmethod
    def get_name(cls) -> str:
        return "confirmed"

    @staticmethod
    def _bank_for(exchange: CollaborationConfigBase) -> BankConfig:
        return bank_names.confirmed_bank(exchange)


class LabelIgnoreCommand(_LabelCommandBase):
    """
    Mark content as not belonging in an exchange, so it can be ignored.

    With --bank, adds the content to the <EXCHANGE>-IGNORE bank of the
    --exchange, or of each exchange it matches, and prints "<bank> <id>"
    for each content added. Without --exchange, content must match.
    With --global, adds it to the GLOBAL-IGNORE bank instead, which
    applies to every exchange.
    """

    @classmethod
    def get_name(cls) -> str:
        return "ignore"

    @staticmethod
    def _bank_for(exchange: CollaborationConfigBase) -> BankConfig:
        return bank_names.ignore_bank(exchange)

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        super().init_argparse(settings, ap)
        ap.add_argument(
            "--global",
            "-g",
            dest="global_",
            action="store_true",
            help=f"add to the {bank_names.ignore_bank_name(None)} bank (implies --bank)",
        )

    def __init__(
        self,
        inputs: t.List[str],
        exchange: t.Optional[CollaborationConfigBase],
        bank: bool,
        only_signal: t.Optional[t.Type[SignalType]],
        hashes: bool,
        global_: bool,
    ) -> None:
        super().__init__(inputs, exchange, bank or global_, only_signal, hashes)
        self.global_ = global_
        if global_ and exchange is not None:
            raise CommandError("--global can't be used with --exchange", 2)

    def _fixed_banks(self) -> t.Optional[t.List[BankConfig]]:
        if self.global_:
            return [bank_names.ignore_bank(None)]
        return super()._fixed_banks()


class LabelCommand(command_base.CommandWithSubcommands):
    """
    Label content as confirmed for an exchange, or to be ignored.

    Takes the same inputs as the match command. Without --bank, the content
    must match an exchange (the --exchange, if given), but nothing is
    recorded yet.

    Examples:
    ```
    $ threatexchange label confirmed --bank --exchange=MY_EXCHANGE photo.jpg
    $ threatexchange label ignore --bank photo.jpg
    $ threatexchange label ignore --global pdq <hash>
    ```
    """

    _SUBCOMMANDS = [LabelConfirmedCommand, LabelIgnoreCommand]


def _exchange_type(name: str, settings: CLISettings) -> CollaborationConfigBase:
    ret = settings.exchanges.exchange_get(name)
    if ret is None:
        raise ArgumentTypeError(f"No such exchange {name!r}")
    return ret
