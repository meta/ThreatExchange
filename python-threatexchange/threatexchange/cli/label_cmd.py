# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Label command, for curating content you've confirmed or want to ignore.
"""

from argparse import ArgumentParser, ArgumentTypeError
import argparse
from dataclasses import dataclass
import typing as t

from threatexchange import common
from threatexchange.classifier.signal_type_match import SignalTypeMatchClassifier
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
from threatexchange.cli.signal_type_index_update import (
    add_new_bank_content_to_index,
)
from threatexchange.cli.storage.file_exchange_and_bank_store import (
    record_key_from_str,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.signal_type.signal_base import FileHasher, SignalType
from threatexchange.storage.interfaces import BankConfig

TSignals = t.Dict[t.Type[SignalType], str]


@dataclass
class _AddedContent:
    """Content that this command added to a bank"""

    bank_name: str
    signals: TSignals
    content_id: int


class _LabelCommandBase(command_base.Command):
    """Shared arguments and behavior of the label subcommands."""

    # Our opinion of the exchange records that labeled content matches
    _OPINION: t.ClassVar[SignalOpinionCategory]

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
            help="also add the content to local banks",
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

        # Match everything first, so nothing is stored if any input fails
        matches = [self._get_matches(settings, *c) for c in contents]
        added: t.List[_AddedContent] = []
        for (_, signals), records in zip(contents, matches):
            for record in records:
                self._set_opinion(settings, record)
            if self.bank:
                self._add_to_banks(settings, signals, records, added)
        # So what was added matches now, rather than after the next rebuild.
        # Once per signal type, since each update reads the bank's ids.
        for s_type in {s for a in added for s in a.signals}:
            add_new_bank_content_to_index(s_type, settings.banks, settings.indices)

    def _get_matches(
        self, settings: CLISettings, source: str, signals: TSignals
    ) -> t.List["_MatchedRecord"]:
        """
        The exchange records to label, limited to --exchange.

        Raises CommandError if there are none, unless the banks to add to
        are already known without them.
        """
        records = _match_records(settings, signals, self.exchange)
        if not records and not (self.bank and self._fixed_banks()):
            raise CommandError(
                f"No exchange matches {source}"
                f"{_fetch_hint(settings, signals, self.exchange)}",
                2,
            )
        return records

    def _set_opinion(self, settings: CLISettings, record: "_MatchedRecord") -> None:
        # TODO: Send it to the exchange, if its API supports that. Until then,
        # it's only kept locally, marked as not synced.
        settings.exchanges.exchange_set_opinion(
            record.exchange.name,
            record_key_from_str(record.key),
            self._OPINION,
            record.signal_types,
        )
        print(record.exchange.name, record.key, self._OPINION.name)

    def _add_to_banks(
        self,
        settings: CLISettings,
        signals: TSignals,
        records: t.Sequence["_MatchedRecord"],
        added: t.List[_AddedContent],
    ) -> None:
        """Add to banks, and append what was added to added"""
        banks = self._fixed_banks()
        if banks is None:
            # Several records can be from the same exchange
            exchanges = {r.exchange.name: r.exchange for r in records}
            banks = [self._bank_for(e) for e in exchanges.values()]
        for bank in banks:
            if settings.banks.get_bank(bank.name) is None:
                settings.banks.bank_update(bank, create=True)
            # Content added by this command isn't in the indices yet
            content_id = next(
                (
                    a.content_id
                    for a in added
                    if a.bank_name == bank.name and _has_signals(a.signals, signals)
                ),
                None,
            )
            if content_id is None:
                content_id = _content_in_bank(settings, bank.name, signals)
            if content_id is None:
                content_id = settings.banks.bank_add_content(bank.name, signals)
                added.append(_AddedContent(bank.name, signals, content_id))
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


@dataclass
class _MatchedRecord:
    """A record fetched from an exchange, that content matched"""

    exchange: CollaborationConfigBase
    key: str  # As in BankContentConfig.collab_metadata
    signal_types: t.List[t.Type[SignalType]]  # What it matched on


def _match_records(
    settings: CLISettings,
    signals: TSignals,
    only: t.Optional[CollaborationConfigBase],
) -> t.List[_MatchedRecord]:
    """
    Find the exchange records that signals match, sorted by exchange and key.

    Banks' matching settings apply, but ignore banks don't, so content that
    was labeled to be ignored can be labeled again.
    """
    result = SignalTypeMatchClassifier(
        settings.signal_types, settings.content_types, settings.indices, settings.banks
    ).match_signals(
        [s_type.fromStr(value) for s_type, value in signals.items()],
        apply_ignore_banks=False,
    )
    signal_types: t.Dict[int, t.List[t.Type[SignalType]]] = {}
    for info in result.labels.values():
        for match in info.matches:
            signal_types.setdefault(match.bank_content_id, []).append(match.signal_type)

    ret: t.List[_MatchedRecord] = []
    for content in settings.banks.bank_content_get(signal_types):
        # Only the content of exchange banks has collab_metadata
        for name, keys in content.collab_metadata.items():
            exchange = settings.exchanges.exchange_get(name)
            if exchange is None or (only is not None and name != only.name):
                continue
            ret.extend(
                _MatchedRecord(exchange, key, signal_types[content.id]) for key in keys
            )
    return sorted(ret, key=lambda r: (r.exchange.name, r.key))


def _content_in_bank(
    settings: CLISettings, bank_name: str, signals: TSignals
) -> t.Optional[int]:
    """
    The id of content in the bank with all of these signals, if there is any.

    It's found through the indices, which are current for content added by
    label. Content added by earlier versions isn't in them until a rebuild.
    """
    candidates: t.Set[int] = set()
    for s_type, val in signals.items():
        index = settings.indices.get_signal_type_index(s_type)
        if index is not None:
            candidates.update(m.metadata for m in index.query(val))
    in_bank = [
        c.id
        for c in settings.banks.bank_content_get(candidates)
        if c.bank.name == bank_name
    ]
    stored = settings.banks.bank_content_get_signals(in_bank)
    wanted = {s_type.get_name(): val for s_type, val in signals.items()}
    for content_id in sorted(in_bank):
        # Indices can match near values, but only the same value is a repeat
        if all(stored[content_id].get(n) == v for n, v in wanted.items()):
            return content_id
    return None


def _has_signals(content: TSignals, signals: TSignals) -> bool:
    """Whether content has all of these signals, with the same values"""
    return all(content.get(s_type) == val for s_type, val in signals.items())


def _fetch_hint(
    settings: CLISettings,
    signals: TSignals,
    only: t.Optional[CollaborationConfigBase],
) -> str:
    """
    Suggest fetching, if that could be why nothing matched.

    That includes exchanges last fetched by a version that didn't store
    records as bank content: they have no fetch status either.
    """
    names = settings.exchanges.exchanges_get() if only is None else [only.name]
    fetched = all(
        settings.exchanges.exchange_get_fetch_status(n).last_fetch_complete_ts
        for n in names
    )
    indexed = any(settings.indices.get_signal_type_index(s) for s in signals)
    return "" if names and fetched and indexed else ". Do you need to fetch?"


class LabelConfirmedCommand(_LabelCommandBase):
    """
    Confirm that content belongs in an exchange.

    Stores a positive opinion of each exchange record the content matches,
    and prints "<exchange> <record key> <opinion>" for each. Opinions aren't
    sent to the exchange yet.

    With --bank, also adds the content to the <EXCHANGE>-CONFIRMED bank of
    the --exchange, or of each exchange it matches, and prints "<bank> <id>"
    for each content added. Content that a bank already has, with the same
    signals, isn't added again, and its id is printed. It matches as soon as
    it's added. Content must match, unless both --bank and --exchange are
    given.
    """

    _OPINION = SignalOpinionCategory.POSITIVE_CLASS

    @classmethod
    def get_name(cls) -> str:
        return "confirmed"

    @staticmethod
    def _bank_for(exchange: CollaborationConfigBase) -> BankConfig:
        return bank_names.confirmed_bank(exchange)


class LabelIgnoreCommand(_LabelCommandBase):
    """
    Mark content as not belonging in an exchange, so it can be ignored.

    Stores a negative opinion of each exchange record the content matches,
    and prints "<exchange> <record key> <opinion>" for each. Opinions aren't
    sent to the exchange yet.

    With --bank, also adds the content to the <EXCHANGE>-IGNORE bank of the
    --exchange, or of each exchange it matches, and prints "<bank> <id>"
    for each content added. Content that a bank already has, with the same
    signals, isn't added again, and its id is printed. It matches as soon as
    it's added. Content must match, unless both --bank and --exchange are
    given.

    With --global, only adds it to the GLOBAL-IGNORE bank, which applies to
    every exchange, and stores no opinions.
    """

    _OPINION = SignalOpinionCategory.NEGATIVE_CLASS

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

    def _get_matches(
        self, settings: CLISettings, source: str, signals: TSignals
    ) -> t.List[_MatchedRecord]:
        if self.global_:
            return []  # It isn't about any one exchange
        return super()._get_matches(settings, source, signals)


class LabelCommand(command_base.CommandWithSubcommands):
    """
    Label content as confirmed for an exchange, or to be ignored.

    Takes the same inputs as the match command. Labels are stored as your
    opinion of the exchange records that the content matches. With --bank,
    the content is also added to local banks.

    Examples:
    ```
    $ threatexchange label confirmed photo.jpg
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
