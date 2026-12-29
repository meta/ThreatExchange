#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Match command for parsing simple data sources against the dataset.
"""

from dataclasses import dataclass, field
import argparse
import logging
import pathlib
import sys
import typing as t
import tempfile


from threatexchange import common
from threatexchange.classifier.signal_type_match import BankMatch
from threatexchange.cli import command_base
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.content_input import (
    ContentInput,
    parse_hash_rows,
    resolve_inputs,
    signal_types_for_content,
    validate_signal,
)
from threatexchange.cli.helpers import restore_dashdash
from threatexchange.cli.storage.file_exchange_and_bank_store import (
    record_key_from_str,
)
from threatexchange.content_type.content_base import ContentType, RotationType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.write_api_mixins import (
    ExchangeRecordRef,
    ExchangeWithMatchedOnPlatform,
)
from threatexchange.signal_type.signal_base import (
    SignalType,
    MatchesStr,
    FileHasher,
)
from threatexchange.signal_type.index import (
    SignalTypeIndex,
    SignalSimilarityInfo,
)
from threatexchange.storage.interfaces import (
    BankConfig,
    BankContentConfig,
    SignalQueryHistoryRecord,
)

THasIndex = t.Callable[[t.Type[SignalType]], bool]


@dataclass
class _Match:
    """One match in one bank, which can be printed as a line of output"""

    signal_type: t.Type[SignalType]
    bank_name: str
    similarity_info: SignalSimilarityInfo
    # Only set for the default format: the opinion category and any labels
    opinion: str = ""
    # Only set for the --bank-content format
    bank_content_id: t.Optional[int] = None
    rotation_type: t.Optional[RotationType] = None

    @property
    def _distance_str(self) -> str:
        # Supposed to be without whitespace, but let's make sure
        return "".join(self.similarity_info.pretty_str().split())

    def default_str(self) -> str:
        rotation = "" if self.rotation_type is None else f"{self.rotation_type.name} "
        return (
            f"{self.signal_type.get_name()} {rotation}{self._distance_str}"
            f" ({self.bank_name}) {self.opinion}"
        )

    def bank_content_str(self) -> str:
        # In brackets, so there are always 4 columns
        rotation = "" if self.rotation_type is None else f"[{self.rotation_type.name}]"
        return (
            f"{self.bank_name} {self.bank_content_id}"
            f" {self.signal_type.get_name()}{rotation} {self._distance_str}"
        )


class MatchCommand(command_base.Command):
    """
    Match content to fetched signals and local banks

    Runs the given content through applicable SignalTypes, and compare it
    with previously fetched signals, and with the content of local banks
    (see `threatexchange label --bank`), stored in the index files. Only
    SignalTypes supported by the CLI and your extensions can be matched,
    even if you can fetch them. Any matches will be printed to screen.

    # Input
    The arguments are an optional content type or signal type, followed by
    the inputs. A file named like a type can be given as ./photo.
    ```
    # A file, with its content type inferred from it
    $ threatexchange match my_photo.jpg

    # A file, with an explicit content type
    $ threatexchange match photo my_photo.jpg

    # Inline text
    $ threatexchange match -- This is my cool text

    # As stdin, which can also be the output of the hash command
    $ echo This is my cool text | threatexchange match text -
    $ threatexchange hash photo my_photo.jpg | threatexchange match

    # Signal values, by naming the signal type
    $ threatexchange match pdq <hash>
    $ threatexchange match -S pdq <hash>

    # The signals from an earlier match, by the id it printed
    $ threatexchange match m244083ed-f3e3-4468-8104-cc0b9add7f36
    ```

    URLs are downloaded and their contents matched, except with the url
    content type, where each input is the URL to match, as in
    `threatexchange match url https://example.com/page`.

    Without a content type, files and URLs are matched by their extension,
    or by their contents if the extension is unknown. Input where every line
    looks like "<signal type> <value>" (as the hash command prints) is matched
    as signal values. Anything that is not a file, URL, `-` or `--` is a
    signal value, which needs --only-signal (-S) or a leading signal type.

    A match history id is "m" followed by a UUID, and is read as one even if
    a file with the same name exists. A leading content type or signal type
    limits which of its signals are matched. Matching one doesn't record a
    new id. See `threatexchange dataset history`.

    # Output
    The output of this command is in the following format:

    <signal type> <distance> (<bank name>) <opinion category> <label1>,<label2>,...

    The distance is - for signal types without one. The signals fetched from
    a collaboration are in the bank with its name. Only the first match in
    each bank is printed for each signal type, unless --all is given.

    The category is key to understanding what you might want to do with a match.
    Here's an explanation of the categories. Opinion categories:
    * POSITIVE_CLASS:
      All contributors of this signal believe that matching content should belong
    * INVESTIGATION_SEED:
      This content needs manual investigation to confirm or fanout to find the
      content that fits the collaboration
    * DISPUTED:
      Some members have said that this signal can be used to find content
      that fits the collaboration, but others have said it matches content
      that does not belong in the collaboration.
    * NEGATIVE_CLASS:
      Members have said content that matches does not belong in the
      collaboration, matches the wrong content on their platform, or that this
      is informational content that shouldn't be treated the same as
      POSITIVE_CLASS content.
    * ON_PLATFORM:
      The only opinion is that this signal has matched content on a platform.
      It says nothing about whether that content fits the collaboration.

    Content that isn't from a collaboration has no opinions, so its category
    comes from its bank: NEGATIVE_CLASS for ignore banks, and POSITIVE_CLASS
    for others, such as <COLLAB>-CONFIRMED.

    Matches that an ignore bank suppresses aren't printed, and neither are
    those in the ignore bank itself. --show-false-positives prints both.

    With --bank-content, the format is these 4 columns instead:

    <bank name> <bank content id> <signal type> <distance>

    See the content with `threatexchange bank content <bank content id>`.
    With --rotations, the rotation is added to the signal type, as in
    pdq[ROTATE90].

    # Sharing matches
    An exchange set to share matches (`threatexchange config collab ...
    --share-matched`) is told about each of its records that content
    matched, once all the inputs have been matched. That's every record
    found, not only the ones printed, but not those suppressed by an ignore
    bank, even with --show-false-positives. A record is shared once, and not
    at all if it was labeled (see `threatexchange label`). Signal types still
    matched against an index built by an earlier version share nothing until
    the next fetch rebuilds it.

    A summary goes to stderr. A match that couldn't be shared is saved, and
    is retried the next time content matches the record. Stdout and the
    exit code are the same either way.
    """

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        content_types = sorted(settings.content_types.get_content_type_configs())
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
            help=(
                "match precomputed signals. With multiple signal types and no -S,"
                " each row must start with '<signal_type> <signal_value>' as printed"
                " by ordinary hash output. With -S, a matching prefix is optional."
                " Only needed when a content type is given, or to force input"
                " that could be content to be read as signals."
            ),
        )

        ap.add_argument(
            "inputs",
            nargs=argparse.REMAINDER,
            metavar="[content_type|signal_type] input",
            help=(
                f"optional content type ({', '.join(content_types)}) or signal type,"
                " then files, URLs, - for stdin, -- to interpret the remainder as"
                " text, match history ids (m<uuid>), or signal values."
                " With no inputs, reads stdin."
            ),
        )

        ap.add_argument(
            "--show-false-positives",
            action="store_true",
            help=(
                "also show the matches that ignore banks suppress,"
                " and those in the ignore banks"
            ),
        )

        ap.add_argument(
            "--hide-disputed",
            action="store_true",
            help="hide matches if someone has disputed them",
        )
        ap.add_argument(
            "--all",
            "-A",
            action="store_true",
            help="show all matches, not just one per bank and signal type",
        )
        ap.add_argument(
            "--bank-content",
            action="store_true",
            help=(
                "print matches as"
                " '<bank name> <bank content id> <signal type> <distance>'"
            ),
        )
        ap.add_argument(
            "--rotations",
            "-R",
            action="store_true",
            help="for photos, generate and match all 8 simple rotations",
        )

    def __init__(
        self,
        inputs: t.List[str],
        only_signal: t.Optional[t.Type[SignalType]],
        hashes: bool,
        show_false_positives: bool,
        hide_disputed: bool,
        all: bool,
        rotations: bool = False,
        bank_content: bool = False,
    ) -> None:
        self.inputs = restore_dashdash(inputs)
        self.only_signal = only_signal
        self.as_hashes = hashes
        self.show_false_positives = show_false_positives
        self.hide_disputed = hide_disputed
        self.all = all
        self.rotations = rotations
        self.bank_content = bank_content

    def execute(self, settings: CLISettings) -> None:
        inputs = self._resolve_inputs(settings)

        if not settings.legacy_index.list() and settings.indices.is_empty():
            if settings.has_configured_exchanges():
                raise CommandError("No indices available. Do you need to fetch?")
            self.stderr("You haven't built any indices, so we'll call `fetch` for you!")
            FetchCommand().execute(settings)
        if self.bank_content and settings.legacy_index.list():
            # Their matches are records, without the bank content they're from
            raise CommandError.user(
                "--bank-content can't be used with match indices built by an "
                "earlier version. Run `threatexchange fetch` to rebuild them."
            )

        sharing = _collabs_sharing_matches(settings)
        matcher = _Matcher(
            settings,
            self.only_signal,
            share_with=sharing,
            show_suppressed=self.show_false_positives,
            by_content=self.bank_content,
        )

        with settings.history as history:
            for inp in inputs:
                queries: t.List[_Query]
                if inp.path is None:
                    queries = _history_record_queries(
                        inp.record, inp.hash_types, matcher.has_index
                    )
                elif inp.content_type is None:
                    queries = _hash_queries(
                        inp.path,
                        inp.hash_types,
                        matcher.has_index,
                        strip_prefix=inp.strip_prefix,
                    )
                else:
                    signal_types = self._signal_types_for_content(
                        settings, inp.content_type
                    )
                    logging.info(
                        "Signal types that apply to %s: %s",
                        inp.path,
                        ", ".join(s.get_name() for s in signal_types) or "None!",
                    )
                    queries = _file_queries(
                        inp.path,
                        [s for s in signal_types if matcher.has_index(s)],
                        inp.record,
                        rotations=self.rotations,
                    )
                    if inp.record.signal_type_name_to_signal:
                        self.stderr(f"m{inp.record.id}")
                        inp.record.content_type_name = inp.content_type.get_name()
                        history.append(inp.record)

                results = [r for q in queries for r in matcher.match(q)]
                if self.rotations:
                    # By signal type, then rotation, as before
                    type_order = list(
                        dict.fromkeys(s for q in queries for s in q.signals)
                    )
                    results.sort(key=lambda r: type_order.index(r.signal_type))

                seen = set()  # TODO - maybe take the highest certainty?
                for r in results:
                    key = (r.signal_type, r.bank_name)
                    if not self.all and key in seen:
                        continue
                    seen.add(key)
                    print(
                        r.bank_content_str() if self.bank_content else r.default_str()
                    )

        if not matcher.had_any_index:
            if matcher.disabled:
                self.stderr(
                    "Nothing to match against. Disabled signal types: "
                    + ", ".join(sorted(matcher.disabled))
                )
            else:
                self.stderr("No data to match against")

        # After everything is printed, so a slow or failing API doesn't hold
        # up or interleave with the output
        sys.stdout.flush()
        _share_matches(settings, sharing, matcher.matched_records)

    def _signal_types_for_content(
        self, settings: CLISettings, content_type: t.Type[ContentType]
    ) -> t.List[t.Type[SignalType]]:
        return signal_types_for_content(settings, content_type, self.only_signal)

    def _resolve_inputs(self, settings: CLISettings) -> t.List[ContentInput]:
        ret = resolve_inputs(
            settings,
            self.inputs,
            only_signal=self.only_signal,
            as_hashes=self.as_hashes,
            verb="match",
        )
        for inp in ret:
            if inp.path is None and self.rotations:
                raise CommandError.user(
                    "--rotations can't be used with match history ids, "
                    "since the hashes of rotations are not recorded"
                )
            if (
                self.rotations
                and inp.content_type is not None
                and not issubclass(inp.content_type, PhotoContent)
            ):
                raise CommandError(
                    "--rotations flag is only available for Photo content type", 2
                )
        return ret


@dataclass
class _Query:
    """The signals of one input, or one rotation of it, matched together."""

    signals: t.Dict[t.Type[SignalType], str]
    rotation_type: t.Optional[RotationType] = None


class _Matcher:
    """
    Matches signals against the bank content indices.

    A signal type that still has an index built by an earlier version (until
    the next full rebuild deletes it) is matched against that instead. That
    gives the same results as earlier versions, before the records they
    fetched are copied into banks.

    Either way, disabled signal types aren't matched, and those with a
    fractional enabled ratio only match the signals that win its coin flip.

    By default, matches in exchange banks are of the fetched records. With
    by_content, there's a match for each bank content instead, with its id.
    Legacy indices don't have those.

    Matches that ignore banks suppress are left out, unless show_suppressed.
    Then the matches in the ignore banks are included too.

    The records found in banks for the collabs in share_with are kept in
    matched_records, whether or not they're printed, unless an ignore bank
    suppresses them. Legacy index matches have no record keys, so they're
    never kept.
    """

    def __init__(
        self,
        settings: CLISettings,
        only_signal: t.Optional[t.Type[SignalType]],
        share_with: t.Collection[str] = (),
        show_suppressed: bool = False,
        by_content: bool = False,
    ) -> None:
        self.settings = settings
        self.only_signal = only_signal
        self.share_with = share_with
        self.show_suppressed = show_suppressed
        self.by_content = by_content
        # collab name -> record key string -> record
        self.matched_records: t.Dict[str, t.Dict[str, _MatchedRecord]] = {}
        self.bank_matcher = settings.make_bank_matcher()
        self._type_configs = settings.signal_types.get_signal_type_configs()
        # Names of signal types that would apply, but are disabled
        self.disabled: t.Set[str] = set()
        self._legacy: t.Dict[t.Type[SignalType], t.Optional[SignalTypeIndex]] = {}
        self._has_index: t.Dict[t.Type[SignalType], bool] = {}
        self.had_any_index = False

    def _legacy_index(self, s_type: t.Type[SignalType]) -> t.Optional[SignalTypeIndex]:
        if s_type not in self._legacy:
            self._legacy[s_type] = self.settings.legacy_index.load(s_type)
        return self._legacy[s_type]

    def has_index(self, s_type: t.Type[SignalType]) -> bool:
        """Whether signals of this type can be matched, so it's also enabled."""
        if self.only_signal not in (None, s_type):
            return False
        name = s_type.get_name()
        if not self._type_configs[name].enabled:
            if name not in self.disabled:
                logging.info("%s is disabled, skipping", name)
            self.disabled.add(name)
            return False
        if s_type not in self._has_index:
            has = (
                self._legacy_index(s_type) is not None
                or self.settings.indices.get_current_signal_type_index(s_type)
                is not None
            )
            if not has:
                logging.info("No index for %s, skipping", s_type.get_name())
            self._has_index[s_type] = has
            self.had_any_index |= has
        return self._has_index[s_type]

    def match(self, query: _Query) -> t.List[_Match]:
        """The matches of one query, by signal type in the query's order."""
        matches: t.List[_Match] = []
        bank_signals: t.Dict[t.Type[SignalType], str] = {}
        for s_type, signal in query.signals.items():
            legacy = self._legacy_index(s_type)
            if legacy is None:
                bank_signals[s_type] = signal
            # The bank matcher does this check for the others
            elif self._type_configs[s_type.get_name()].enabled_for_signal(signal):
                matches.extend(
                    _Match(s_type, collab_name, m.similarity_info, str(metadata))
                    for m in legacy.query(signal)
                    for collab_name, metadata in m.metadata
                )
        if bank_signals:
            matches.extend(self._match_banks(bank_signals))
        order = list(query.signals)
        matches.sort(key=lambda m: order.index(m.signal_type))
        for m in matches:
            m.rotation_type = query.rotation_type
        return matches

    def _match_banks(self, signals: t.Dict[t.Type[SignalType], str]) -> t.List[_Match]:
        """
        Match against the bank content indices.

        Matches in exchange banks come first, in the order of the exchanges,
        then those in other banks, by bank name and content id.
        """
        # Text for MatchesStr types, which fromStr() isn't for
        result = self.bank_matcher.match_queries(signals)
        bank_matches = [m for info in result.labels.values() for m in info.matches]
        shareable = {m.bank_content_id for m in bank_matches}
        if self.show_suppressed:
            result = self.bank_matcher.match_queries(signals, apply_ignore_banks=False)
            bank_matches = [m for info in result.labels.values() for m in info.matches]
        if not bank_matches:
            return []
        contents = {
            c.id: c
            for c in self.settings.banks.bank_content_get(
                {m.bank_content_id for m in bank_matches}
            )
        }
        hits = [
            (m, contents[m.bank_content_id])
            for m in bank_matches
            if m.bank_content_id in contents
        ]
        # Only the content of exchange banks has collab_metadata
        from_records = self._match_records(
            [(m, c) for m, c in hits if c.collab_metadata], shareable
        )
        if self.by_content:
            collab_order = {
                name: i
                for i, name in enumerate(self.settings.exchanges.exchanges_get())
            }
            hits.sort(
                key=lambda h: (
                    collab_order.get(h[1].bank.name, len(collab_order)),
                    h[1].bank.name,
                    # By record key, as _match_records orders them, so both
                    # formats print the same match without --all
                    min(h[1].collab_metadata.get(h[1].bank.name, ()), default=""),
                    h[1].id,
                )
            )
            return [
                _Match(
                    m.signal_type, c.bank.name, m.similarity_info, bank_content_id=c.id
                )
                for m, c in hits
            ]
        others = sorted(
            ((m, c) for m, c in hits if not c.collab_metadata),
            key=lambda h: (h[1].bank.name, h[1].id),
        )
        return from_records + [
            _Match(m.signal_type, c.bank.name, m.similarity_info, _bank_opinion(c.bank))
            for m, c in others
        ]

    def _match_records(
        self,
        hits: t.Sequence[t.Tuple[BankMatch, BankContentConfig]],
        shareable: t.Container[int],
    ) -> t.List[_Match]:
        """
        Look up the records of matches in exchange banks.

        Matches are grouped and ordered as the legacy index had them, so the
        first match of a collab, which is the one printed without --all, is
        the same. That is one per signal value, ordered by the first record
        with it, by collab and then record key. Its opinion is from what each
        collab's API converts its records with that value to.

        With by_content, only keeps the records to share, and returns nothing.
        """
        content_signals = self.settings.banks.bank_content_get_signals(
            {c.id for _, c in hits}
        )
        collabs = self.settings.exchanges.exchanges_get()
        collab_order = {name: i for i, name in enumerate(collabs)}

        groups: t.Dict[t.Tuple[t.Type[SignalType], str], _RecordGroup] = {}
        for m, content in hits:
            value = content_signals.get(content.id, {}).get(m.signal_type.get_name())
            if value is None:
                continue
            for collab_name, keys in content.collab_metadata.items():
                if collab_name not in collabs:
                    continue
                share = collab_name in self.share_with and content.id in shareable
                if self.by_content and not share:
                    continue
                for key_str in keys:
                    key = record_key_from_str(key_str)
                    try:
                        record = self.settings.exchanges.exchange_get_data(
                            collab_name, key
                        )
                    except KeyError:
                        logging.warning(
                            "No record %s in %s for bank content %d",
                            key_str,
                            collab_name,
                            content.id,
                        )
                        continue
                    if share:
                        self.matched_records.setdefault(collab_name, {}).setdefault(
                            key_str, _MatchedRecord(key, record)
                        ).signal_types.add(m.signal_type)
                    if self.by_content:
                        continue
                    group = groups.setdefault(
                        (m.signal_type, value), _RecordGroup(m.similarity_info)
                    )
                    group.add(
                        (collab_order[collab_name], collab_name), key_str, key, record
                    )

        apis = self.settings.exchanges.exchange_apis_get_installed()
        ret: t.List[_Match] = []
        for (s_type, value), group in sorted(
            groups.items(), key=lambda item: item[1].first
        ):
            for (_, collab_name), records in sorted(group.by_collab.items()):
                collab = collabs[collab_name]
                if collab.api not in apis:
                    continue
                converted = (
                    apis[collab.api]
                    .naive_convert_to_signal_type([s_type], collab, records)
                    .get(s_type, {})
                )
                if value in converted:
                    ret.append(
                        _Match(
                            s_type,
                            collab_name,
                            group.similarity_info,
                            str(converted[value]),
                        )
                    )
        return ret


def _bank_opinion(bank: BankConfig) -> str:
    """The opinion category of content that isn't from an exchange"""
    return (
        SignalOpinionCategory.NEGATIVE_CLASS
        if bank.suppresses
        else SignalOpinionCategory.POSITIVE_CLASS
    ).name


@dataclass
class _RecordGroup:
    """The records with one signal value, which the legacy index had one entry for"""

    similarity_info: SignalSimilarityInfo
    # (collab position, collab name) -> record key -> record
    by_collab: t.Dict[t.Tuple[int, str], t.Dict[t.Any, t.Any]] = field(
        default_factory=dict
    )
    # Where the legacy index had it: (collab position, record key string)
    first: t.Tuple[int, str] = (sys.maxsize, "")

    def add(
        self, collab: t.Tuple[int, str], key_str: str, key: t.Any, record: t.Any
    ) -> None:
        self.by_collab.setdefault(collab, {})[key] = record
        self.first = min(self.first, (collab[0], key_str))


@dataclass
class _MatchedRecord:
    """A record that content matched, to share with its exchange"""

    # What the exchange's API identifies the record by, as fetch_iter() returned
    # it. Its type depends on the API (local files use (signal type, signal))
    key: t.Any
    # The stored record, as last fetched: the API's own metadata class, such as
    # NCMECSignalMetadata
    value: t.Any
    # The signal types that the content matched the record on
    signal_types: t.Set[t.Type[SignalType]] = field(default_factory=set)


def _collabs_sharing_matches(
    settings: CLISettings,
) -> t.Dict[str, CollaborationConfigBase]:
    """The enabled collabs set to share matches, whose API can take them"""
    apis = settings.exchanges.exchange_apis_get_installed()
    ret = {}
    for name, collab in settings.exchanges.exchanges_get().items():
        api_cls = apis.get(collab.api)
        if (
            collab.enabled
            and collab.share_matched
            and api_cls is not None
            and issubclass(api_cls, ExchangeWithMatchedOnPlatform)
        ):
            ret[name] = collab
    return ret


def _share_matches(
    settings: CLISettings,
    collabs: t.Mapping[str, CollaborationConfigBase],
    matched: t.Mapping[str, t.Mapping[str, _MatchedRecord]],
) -> None:
    """
    Store each match as our ON_PLATFORM opinion of the record, then share it.

    A match is stored first and marked synced only once the API accepts it,
    so one that fails is kept, and sent the next time content matches it.
    Records that already have an opinion, shared or not, aren't sent.
    """
    total_failed = 0
    for name, records in matched.items():
        pending = [
            r
            for r in records.values()
            if settings.exchanges.exchange_set_opinion(
                name, r.key, SignalOpinionCategory.ON_PLATFORM, r.signal_types
            )
        ]
        if not pending:
            continue
        shared = 0
        error = None
        try:
            client = settings.exchanges.exchange_get_client(collabs[name])
            # _collabs_sharing_matches checked the API class
            assert isinstance(client, ExchangeWithMatchedOnPlatform)
        except Exception as e:
            # One error for the exchange: nothing can be sent without a client
            logging.info("Couldn't make a client for %s", name, exc_info=True)
            error = _error_str(e)
        else:
            for r in pending:
                signal_types = sorted(r.signal_types, key=lambda s: s.get_name())
                try:
                    client.submit_matched(
                        ExchangeRecordRef(r.key, r.value, signal_types)
                    )
                except Exception as e:
                    logging.info(
                        "Couldn't share the match of %s %r", name, r.key, exc_info=True
                    )
                    error = error or _error_str(e)
                    continue
                settings.exchanges.exchange_mark_opinion_synced(
                    name, r.key, SignalOpinionCategory.ON_PLATFORM
                )
                shared += 1
        failed = len(pending) - shared
        line = f"{name} matches: {shared} shared"
        if failed:
            line += f", {failed} failed ({error})"
        MatchCommand.stderr(line)
        total_failed += failed
    if total_failed:
        MatchCommand.stderr(
            f"Couldn't share {total_failed} match(es). They're saved, and "
            "retried the next time content matches them."
        )


def _error_str(e: Exception) -> str:
    return f"{type(e).__name__}: {e}"[:500]


def _history_record_queries(
    record: SignalQueryHistoryRecord,
    hash_types: t.Sequence[t.Type[SignalType]],
    has_index: THasIndex,
) -> t.List[_Query]:
    """
    Match the signals recorded by an earlier match.

    Signals of other types, or without an index, are skipped.
    """
    types_by_name = {s_type.get_name(): s_type for s_type in hash_types}
    signals: t.Dict[t.Type[SignalType], str] = {}
    for st_name, signal in record.signal_type_name_to_signal.items():
        s_type = types_by_name.get(st_name)
        if s_type is None or not has_index(s_type):
            logging.info(
                "Skipping %s from m%s, which doesn't apply", st_name, record.id
            )
            continue
        signals[s_type] = validate_signal(s_type, signal, f"m{record.id}")
    if not signals:
        MatchCommand.stderr(
            f"m{record.id} has no signals that apply, so nothing was matched"
        )
        return []
    return [_Query(signals)]


def _file_queries(
    path: pathlib.Path,
    signal_types: t.Sequence[t.Type[SignalType]],
    hist_record: SignalQueryHistoryRecord,
    rotations: bool = False,
) -> t.List[_Query]:
    """
    Hash a file with each signal type.

    The hashes are recorded in hist_record, except for rotations.
    """
    if not rotations:
        signals: t.Dict[t.Type[SignalType], str] = {}
        for s_type in signal_types:
            if issubclass(s_type, MatchesStr):
                signals[s_type] = path.read_text()
                continue
            assert issubclass(s_type, FileHasher)
            hash = s_type.hash_from_file(path)
            if hash:
                signals[s_type] = hash
                hist_record.signal_type_name_to_signal[s_type.get_name()] = hash
            # Otherwise, e.g. a photo below the PDQ quality threshold has no
            # hash to match
        return [_Query(signals)] if signals else []

    # Rotations are only for photos, so every signal type hashes files
    image_data = path.read_bytes()
    rotated_images: t.Dict[RotationType, bytes] = PhotoContent.all_simple_rotations(
        image_data
    )
    ret = []
    for rotation_type, rotated_bytes in rotated_images.items():
        # Create a temporary file to hold the image bytes
        with tempfile.NamedTemporaryFile() as temp_file:
            temp_file.write(rotated_bytes)
            temp_file.flush()
            temp_file_path = pathlib.Path(temp_file.name)
            signals = {}
            for s_type in signal_types:
                assert issubclass(s_type, FileHasher)
                hash = s_type.hash_from_file(temp_file_path)
                if hash:
                    signals[s_type] = hash
        if signals:
            ret.append(_Query(signals, rotation_type))
    return ret


def _hash_queries(
    path: pathlib.Path,
    hash_types: t.Sequence[t.Type[SignalType]],
    has_index: THasIndex,
    *,
    strip_prefix: bool,
) -> t.List[_Query]:
    """
    Match rows of signal values (see parse_hash_rows), one query per row.

    Known types without an index are skipped, not reinterpreted as another type.
    Every row is read before matching, so a bad row does not partially print a
    file.
    """
    return [
        _Query({s_type: validate_signal(s_type, hash, str(path))})
        for s_type, hash in parse_hash_rows(path, hash_types, strip_prefix=strip_prefix)
        if has_index(s_type)
    ]
