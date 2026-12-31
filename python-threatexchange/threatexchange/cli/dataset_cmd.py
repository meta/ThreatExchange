# Copyright (c) Meta Platforms, Inc. and affiliates.

from argparse import ArgumentParser, ArgumentTypeError
from datetime import datetime
import csv
import logging
import sys
import traceback
import typing as t

from threatexchange import common
from threatexchange.cli import command_base
from threatexchange.cli.bank_upload import upload_pending
from threatexchange.cli.match_share import share_pending_matches
from threatexchange.cli.storage.sqlite_exchange_and_bank_store import (
    record_key_to_str,
)
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.dataset.selection import DatasetSubcommandsImpl
from threatexchange.cli.dataset_index_benchmark_cmd import IndexBenchmarkCommand
from threatexchange.cli.exceptions import CommandError
from threatexchange.content_type.content_base import ContentType
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import (
    SignalUpload,
    UnsyncedOpinion,
    UploadState,
)


def _init_selectors(
    settings: CLISettings,
    ap: ArgumentParser,
    *,
    legacy: bool = False,
    record_filters: bool = True,
) -> None:
    """
    Selectors belong to the leaf, never both parent and leaf defaults.

    Without record_filters, only signal and content types can be selected.
    """
    # New verbs reject legacy flags, including prefixes of canonical options.
    # Existing flag-only calls retain argparse's abbreviation behavior.
    ap.allow_abbrev = legacy
    types = ap.add_mutually_exclusive_group()
    types.add_argument(
        "--only-signals",
        "-s",
        nargs="+",
        default=[],
        type=common.argparse_choices_pre_type(
            choices=[s.get_name() for s in settings.get_all_signal_types()],
            type=settings.get_signal_type,
        ),
        metavar="SIGNAL_TYPE",
        help="only use signals of these types",
    )
    types.add_argument(
        "--only-content",
        "-C",
        nargs="+",
        default=[],
        type=common.argparse_choices_pre_type(
            choices=sorted(settings.content_types.get_content_type_configs().keys()),
            type=settings.get_content_type,
        ),
        metavar="CONTENT_TYPE",
        help="only use signals for these content types",
    )
    if not record_filters:
        return
    ap.add_argument(
        "--only-collabs",
        "-c",
        nargs="+",
        default=[],
        metavar="NAME",
        help="only use these enabled collaborations",
    )
    ap.add_argument(
        "--only-tags",
        "-t",
        nargs="+",
        default=[],
        metavar="STR",
        help="only use items with any of these tags in their opinions",
    )


class DatasetArgumentParser(ArgumentParser):
    """Route verb-less dataset calls to a separate legacy parser.

    Keeping its nargs='+' options off the group parser prevents them swallowing
    canonical verbs or overwriting leaf selectors. Other command parsers use
    ordinary argparse behavior. Legacy values may themselves be verb names.
    """

    legacy_parser: t.Optional[ArgumentParser] = None

    def parse_known_args(self, args=None, namespace=None):
        args = list(sys.argv[1:] if args is None else args)
        if self.legacy_parser is not None and (
            not args
            or args[0] not in {cmd.get_name() for cmd in DatasetCommand._SUBCOMMANDS}
        ):
            if any(arg in ("-h", "--h", "--he", "--hel", "--help") for arg in args):
                # Legacy selectors must not be interpreted as subcommand names.
                return super().parse_known_args(["--help"], namespace)
            return self.legacy_parser.parse_known_args(args, namespace)
        return super().parse_known_args(args, namespace)


class _DatasetOutputCommand(DatasetSubcommandsImpl, command_base.Command):
    def __init__(
        self,
        only_collabs: t.Sequence[str] = (),
        only_signals: t.Sequence[t.Type[SignalType]] = (),
        only_content: t.Sequence[t.Type[ContentType]] = (),
        only_tags: t.Sequence[str] = (),
        print_zeroes: bool = False,
        print_signals_only: bool = False,
    ) -> None:
        super().__init__(only_collabs, only_signals, only_content, only_tags)
        self.print_zeroes = print_zeroes
        self.print_signals_only = print_signals_only

    def _ensure_data(self, settings: CLISettings) -> None:
        """Retain demo auto-fetch for non-clear operations only."""
        collabs = list(settings.exchanges.exchanges_get().values())
        self.copy_legacy_fetched_state(settings, collabs)
        if not any(_has_fetched(settings, c.name) for c in collabs):
            if settings.has_configured_exchanges():
                raise CommandError("No stored state available. Do you need to fetch?")
            from threatexchange.cli.fetch_cmd import FetchCommand

            self.stderr("You haven't fetched any state, so we'll call `fetch` for you!")
            FetchCommand().execute(settings)

    def execute(self, settings: CLISettings) -> None:
        self._ensure_data(settings)
        try:
            self.execute_for_data(settings)
        except BrokenPipeError:
            # Read-only output may be terminated by a downstream consumer.
            pass

    def execute_for_data(self, settings: CLISettings) -> None:
        raise NotImplementedError

    def execute_print_summary(self, settings: CLISettings) -> None:
        signals = self.get_signals(settings, self.get_signal_types(settings))
        by_type = {s_type.get_name(): len(rows) for s_type, rows in signals.items()}
        for s_name, count in sorted(by_type.items(), key=lambda i: (-i[1], i[0])):
            if count or self.print_zeroes:
                print(f"{s_name}: {count}")

    def execute_print_signals(
        self, settings: CLISettings, csv_output: bool = False
    ) -> None:
        signals = self.get_signals(settings, self.get_signal_types(settings))
        print_fn = self._print_stdout
        if csv_output:
            csv_writer = csv.DictWriter(
                sys.stdout, ["signal_type", "signal_str", "collab", "category", "tags"]
            )
            csv_writer.writeheader()
            print_fn = lambda *args: self._print_csv(csv_writer, *args)
        for signal_type, per_signal in signals.items():
            for signal_str, collab_signals in per_signal.items():
                if self.print_signals_only:
                    print_fn("", signal_type, signal_str, None)
                    continue
                for collab_name, metadata in collab_signals:
                    print_fn(collab_name, signal_type, signal_str, metadata)

    def _print_stdout(
        self,
        collab_name: str,
        signal_type: t.Type[SignalType],
        signal_str: str,
        metadata: t.Optional[FetchedSignalMetadata],
    ) -> None:
        if len(self.only_signals) != 1:
            print(signal_type.get_name(), end=" ")
        print(signal_str, end="")
        if not self.print_signals_only:
            if len(self.only_collabs) != 1:
                print("", repr(collab_name), end="")
            print("", metadata, end="")
        print()

    def _print_csv(
        self,
        csvwriter: csv.DictWriter,
        collab_name: str,
        signal_type: t.Type[SignalType],
        signal_str: str,
        metadata: t.Optional[FetchedSignalMetadata],
    ) -> None:
        assert metadata is not None
        agg = metadata.get_as_aggregate_opinion()
        csvwriter.writerow(
            {
                "signal_type": signal_type.get_name(),
                "signal_str": signal_str,
                "collab": collab_name,
                "category": agg.category.name,
                "tags": " ".join(agg.tags),
            }
        )


class DatasetStatsCommand(_DatasetOutputCommand):
    """Print unique signal counts, sorted by descending count then name."""

    @classmethod
    def get_name(cls) -> str:
        return "stats"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        _init_selectors(settings, ap)
        ap.add_argument(
            "--print-zeroes", "-z", action="store_true", help="include counts of 0"
        )

    def execute_for_data(self, settings: CLISettings) -> None:
        self.execute_print_summary(settings)


class DatasetPrintCommand(_DatasetOutputCommand):
    """Print human-readable rows with collaboration metadata."""

    @classmethod
    def get_name(cls) -> str:
        return "print"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        _init_selectors(settings, ap)
        ap.add_argument(
            "--print-signals-only",
            "-S",
            action="store_true",
            help="print each signal once, without collaboration metadata",
        )

    def execute_for_data(self, settings: CLISettings) -> None:
        self.execute_print_signals(settings)


class DatasetCsvCommand(_DatasetOutputCommand):
    """Write selected signals as CSV, including a header even with no rows.

    Columns: signal_type,signal_str,collab,category,tags. Each signal/collab
    gets a row with the aggregate opinion's category and space-joined tags.
    """

    @classmethod
    def get_name(cls) -> str:
        return "csv"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        _init_selectors(settings, ap)

    def execute_for_data(self, settings: CLISettings) -> None:
        self.execute_print_signals(settings, csv_output=True)


class DatasetRebuildIndicesCommand(_DatasetOutputCommand):
    """
    Rebuild selected indexes from fetched data, or clear them without rebuilding.
    """

    @classmethod
    def get_name(cls) -> str:
        return "rebuild-indices"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        # The indices hold every bank, so there are no collaboration or tag
        # filters
        _init_selectors(settings, ap, record_filters=False)
        mode = ap.add_mutually_exclusive_group()
        mode.add_argument(
            "--clear",
            action="store_true",
            help="clear indexes only; do not rebuild or fetch",
        )
        mode.add_argument(
            "--incremental",
            action="store_true",
            help=(
                "only add bank content added since the bank content indexes "
                "were built, rather than rebuild them (content changed or "
                "removed since isn't updated)"
            ),
        )

    def __init__(
        self,
        only_collabs: t.Sequence[str] = (),
        only_signals: t.Sequence[t.Type[SignalType]] = (),
        only_content: t.Sequence[t.Type[ContentType]] = (),
        only_tags: t.Sequence[str] = (),
        clear: bool = False,
        incremental: bool = False,
    ) -> None:
        super().__init__(only_collabs, only_signals, only_content, only_tags)
        self.clear_only = clear
        self.incremental = incremental

    def execute(self, settings: CLISettings) -> None:
        if self.clear_only:
            self.clear(settings)
        else:
            self._ensure_data(settings)
            self.rebuild(settings, self.incremental)

    def execute_for_data(self, settings: CLISettings) -> None:
        self.rebuild(settings, self.incremental)


class DatasetHistoryCommand(command_base.Command):
    """
    Print match history

    Match records are generated by the `match` command, and the ids
    look like a UUID4 prefixed with m. For example:

    m244083ed-f3e3-4468-8104-cc0b9add7f36
    """

    @classmethod
    def get_name(cls) -> str:
        return "history"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        ap.add_argument(
            "match_id",
            nargs="?",
            help="look up a specific record by id",
        )
        ap.add_argument(
            "-n",
            type=int,
            help="how many historical records to fetch",
        )

    def __init__(self, match_id: str, n: t.Optional[int] = None):
        super().__init__()
        self.match_id = match_id
        self.n = n

    def execute(self, settings: CLISettings) -> None:
        if self.match_id is not None:
            record = settings.history.get(self.match_id.removeprefix("m"))

            if record is None:
                raise CommandError.user(
                    "".join(
                        [
                            f"No such ID {self.match_id}",
                            " - a limited number of IDs are retained by default, ",
                            "and its possible to lose IDs if you are running the ",
                            "multiple instances of the process in parallel.",
                        ]
                    )
                )

            print(record.pretty_str())
            return

        hist_records = settings.history.list(self.n)

        for hist_record in hist_records:
            print(hist_record)

        if not hist_records:
            self.stderr("No history. Try calling match on some inputs")


class DatasetShareSyncCommand(command_base.Command):
    """
    Share everything not yet shared with exchanges.

    Uploads: the signals of content in each <NAME>-CONFIRMED bank (see
    `label confirmed --bank`) are uploaded to the exchange <NAME>, if it's
    configured with --share-uploads. This includes content banked before
    --share-uploads was turned on. The same signal is never uploaded to an
    exchange twice. Signals that an exchange doesn't support aren't failures,
    and aren't tried again.

    Matches: matches that `match` couldn't share with an exchange configured
    with --share-matched are sent again.

    Nothing is shared with a disabled exchange until it's enabled again.

    Sharing feedback from `label` will be added later.

    Prints totals for each exchange and kind. Failures are reported on stderr,
    and tried again the next time this runs. Exits 1 if any failed.
    """

    _KINDS = ("uploads", "matches")

    @classmethod
    def get_name(cls) -> str:
        return "share-sync"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        ap.allow_abbrev = False  # As for the other verbs

        def exchange_name(name: str) -> str:
            if settings.exchanges.exchange_get(name) is None:
                raise ArgumentTypeError(f"No such exchange {name!r}")
            return name

        ap.add_argument(
            "--exchange",
            "-e",
            nargs="+",
            action="extend",
            type=exchange_name,
            metavar="NAME",
            help="only share with these exchanges (collaborations)",
        )
        ap.add_argument(
            "--only",
            nargs="+",
            action="extend",
            choices=cls._KINDS,
            help="only share these kinds of things",
        )
        ap.add_argument(
            "--print-each",
            "-P",
            action="store_true",
            help="also print each thing that was shared, on stderr",
        )
        ap.add_argument(
            "--debug",
            action="store_true",
            help="like --print-each, and print the traceback of each failure",
        )

    def __init__(
        self,
        exchange: t.Optional[t.Sequence[str]] = None,
        only: t.Optional[t.Sequence[str]] = None,
        print_each: bool = False,
        debug: bool = False,
    ) -> None:
        super().__init__()
        self.exchange = exchange
        self.kinds = set(only or self._KINDS)
        self.debug = debug
        self.print_each = print_each or debug

    def execute(self, settings: CLISettings) -> None:
        lines: t.List[str] = []
        totals: t.List[str] = []
        failures: t.List[str] = []
        if "uploads" in self.kinds:
            uploads = upload_pending(
                settings,
                exchanges=self.exchange,
                on_error=self._upload_error,
                on_sent=self._uploaded,
            )
            lines.extend(uploads.summary_lines())
            if uploads.summary_lines():
                totals.append(f"Total uploads: {uploads.total()}")
            if uploads.any_failed():
                failures.append(f"upload {uploads.total().failed} signal(s)")
        if "matches" in self.kinds:
            matches = share_pending_matches(
                settings,
                exchanges=self.exchange,
                on_error=self._match_error,
                on_shared=self._match_shared,
            )
            lines.extend(matches.summary_lines())
            if matches.summary_lines():
                totals.append(f"Total matches: {matches.total()}")
            if matches.any_failed():
                failures.append(f"share {matches.total().failed} match(es)")
        if not lines:
            print("Nothing to share")
            return
        for line in lines + totals:
            print(line)
        if failures:
            raise CommandError(
                f"Couldn't {' or '.join(failures)}. "
                "Retry with: tx dataset share-sync"
            )

    def _print_error(self, exchange: str, what: str, error: Exception) -> None:
        self.stderr(f"{exchange}: failed to {what}: {type(error).__name__}: {error}")
        if self.debug:
            self.stderr(
                "".join(
                    traceback.format_exception(type(error), error, error.__traceback__)
                ),
                end="",
            )
        logging.info("Sharing with %s failed", exchange, exc_info=error)

    def _upload_error(
        self, exchange: str, signal: t.Optional[SignalUpload], error: Exception
    ) -> None:
        what = "connect"
        if signal is not None:
            what = f"upload {signal.signal_type} {signal.signal_str}"
        self._print_error(exchange, what, error)

    def _uploaded(self, exchange: str, signal: SignalUpload) -> None:
        if self.print_each:
            state = "uploaded"
            if signal.state == UploadState.UNSUPPORTED:
                state = "unsupported"
            self.stderr(f"{exchange}: {state} {signal.signal_type} {signal.signal_str}")

    def _match_error(
        self, exchange: str, match: t.Optional[UnsyncedOpinion], error: Exception
    ) -> None:
        what = "connect"
        if match is not None:
            what = f"share match {record_key_to_str(match.key)}"
        self._print_error(exchange, what, error)

    def _match_shared(self, exchange: str, match: UnsyncedOpinion) -> None:
        if self.print_each:
            self.stderr(f"{exchange}: shared match {record_key_to_str(match.key)}")


class _LegacyDatasetCommand(_DatasetOutputCommand):
    """Compatibility for the previous flags and bare dataset default."""

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        _init_selectors(settings, ap, legacy=True)
        actions = ap.add_mutually_exclusive_group()
        actions.add_argument("--rebuild-indices", "-r", action="store_true")
        actions.add_argument("--clear-indices", "-X", action="store_true")
        actions.add_argument("--signal-summary", action="store_true")
        actions.add_argument("--print-signals", "-P", action="store_true")
        ap.add_argument("--print-zeroes", "-z", action="store_true")
        output = ap.add_mutually_exclusive_group()
        output.add_argument("--print-signals-only", "-S", action="store_true")
        output.add_argument("--csv", action="store_true")

    def __init__(
        self,
        clear_indices: bool = False,
        rebuild_indices: bool = False,
        signal_summary: bool = False,
        print_signals: bool = False,
        only_collabs: t.Sequence[str] = (),
        only_signals: t.Sequence[t.Type[SignalType]] = (),
        only_content: t.Sequence[t.Type[ContentType]] = (),
        only_tags: t.Sequence[str] = (),
        print_zeroes: bool = False,
        print_signals_only: bool = False,
        csv: bool = False,
    ) -> None:
        super().__init__(
            only_collabs,
            only_signals,
            only_content,
            only_tags,
            print_zeroes,
            print_signals_only,
        )
        self.clear_indices = clear_indices
        self.rebuild_indices = rebuild_indices
        self.print_signals = print_signals
        self.csv = csv

    def execute(self, settings: CLISettings) -> None:
        if self.clear_indices:
            self.clear(settings)
        elif self.rebuild_indices:
            self._ensure_data(settings)
            self.rebuild(settings)
        else:
            super().execute(settings)

    def execute_for_data(self, settings: CLISettings) -> None:
        if self.print_signals:
            self.execute_print_signals(settings, self.csv)
        else:
            self.execute_print_summary(settings)

    def execute_generate_indices(self, settings: CLISettings) -> None:
        """Compatibility for direct callers; new callers use DatasetSubcommandsImpl."""
        self.rebuild(settings)


class DatasetCommand(_LegacyDatasetCommand, command_base.CommandWithSubcommands):
    """Inspect fetched data and manage match indexes.

    Put selectors after the verb, for example:
      threatexchange dataset stats -c SAMPLE_SIGNALS
      threatexchange dataset csv -s url > collab.csv
      threatexchange dataset print -s url -S
      threatexchange dataset rebuild-indices --clear -s url

    Bare dataset still prints stats. Previous flag-only invocations remain
    supported for existing scripts; do not mix legacy actions with new verbs.
    """

    _SUBCOMMANDS = [
        DatasetRebuildIndicesCommand,
        DatasetCsvCommand,
        DatasetStatsCommand,
        DatasetPrintCommand,
        DatasetHistoryCommand,
        DatasetShareSyncCommand,
        IndexBenchmarkCommand,
    ]

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: ArgumentParser) -> None:
        assert isinstance(ap, DatasetArgumentParser)
        legacy = ArgumentParser(prog=ap.prog, add_help=False)
        legacy.set_defaults(command_cls=cls)
        _LegacyDatasetCommand.init_argparse(settings, legacy)
        ap.legacy_parser = legacy


def _has_fetched(settings: CLISettings, collab_name: str) -> bool:
    """Whether a collab has stored records: a fetch committed or completed."""
    status = settings.exchanges.exchange_get_fetch_status(collab_name)
    return status.checkpoint_ts is not None or status.last_fetch_complete_ts is not None
