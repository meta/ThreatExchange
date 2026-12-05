# Copyright (c) Meta Platforms, Inc. and affiliates.

import argparse
import inspect
from itertools import cycle
import logging
from time import perf_counter
import typing as t

from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.command_base import Command
from threatexchange.cli.exceptions import CommandError
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.trend_query import TrendQueryIndex

_QUERY_BATCH_SIZE = 256


def _positive_int(value: str) -> int:
    try:
        count = int(value)
    except ValueError:
        count = 0
    if count <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return count


class DatasetIndexBenchmarkCommand(Command):
    """
    Time queries against the already saved index for one signal type.

    If the type has no synthetic generator, cycle its example signals instead.
    These workloads measure query execution, not detection quality or recall.
    Load only trusted local indexes; some index formats use pickle.
    """

    @classmethod
    def get_name(cls) -> str:
        return "index-benchmark"

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        ap.allow_abbrev = False
        ap.add_argument(
            "signal_type",
            choices=sorted(s.get_name() for s in settings.get_all_signal_types()),
            help="signal type whose saved index to query",
        )
        ap.add_argument(
            "-q",
            "--num-queries",
            type=_positive_int,
            default=1000,
            help="number of queries to execute (default: %(default)s)",
        )

    def __init__(self, signal_type: str, num_queries: int) -> None:
        self.signal_type = signal_type
        self.num_queries = num_queries

    def _load_index(
        self, settings: CLISettings, signal_type: type[SignalType]
    ) -> SignalTypeIndex[t.Any]:
        """Load the same concrete index used by CLI matching, without creating one."""
        try:
            index_cls = signal_type.get_index_cls()
        except NotImplementedError:
            index_cls = None
        if (
            not isinstance(index_cls, type)
            or not issubclass(index_cls, SignalTypeIndex)
            or inspect.isabstract(index_cls)
            or not callable(index_cls.query)
            or index_cls.query is SignalTypeIndex.query
        ):
            raise CommandError.user(f"{self.signal_type} has no queryable index type")

        try:
            index = settings.index.load(signal_type)
        except Exception as exc:
            # Extensions and native serializers do not share one error type.
            logging.debug("Saved index could not be deserialized", exc_info=True)
            raise CommandError.user(
                f"Could not load the saved index for {self.signal_type}"
            ) from exc
        if index is None:
            raise CommandError.user(
                f"No saved index for {self.signal_type}. To rebuild it, run "
                f"`threatexchange dataset rebuild-indices -s {self.signal_type}`."
            )
        if type(index) is not index_cls:
            raise CommandError.user(
                f"Saved index for {self.signal_type} is not a {index_cls.__name__}"
            )
        return index

    def _query_source(
        self, signal_type: type[SignalType], index: SignalTypeIndex[t.Any]
    ) -> tuple[t.Callable[[], str], str]:
        """Distinguish an override from SignalType's example sampler."""
        generator = signal_type.get_random_signal
        base_sampler = SignalType.get_random_signal
        if getattr(generator, "__func__", generator) is not getattr(
            base_sampler, "__func__", base_sampler
        ):
            return generator, "synthetic"
        examples = signal_type.get_examples()
        if not examples:
            raise CommandError.user(
                f"{self.signal_type} has no example signals to query"
            )
        warning = f"Warning: {self.signal_type} has no synthetic generator; cycling example signals."
        if isinstance(index, TrendQueryIndex):
            warning += (
                " Serialized example rules are passed as text, not representative content; "
                "this does not measure typical Trend Query latency."
            )
        self.stderr(warning)
        return cycle(examples).__next__, "repeated examples"

    def execute(self, settings: CLISettings) -> None:
        signal_type = settings.get_signal_type(self.signal_type)
        index = self._load_index(settings, signal_type)
        try:
            next_query, source = self._query_source(signal_type, index)
            elapsed, returned = self._benchmark(index, next_query)
        finally:
            index.dispose()

        print(
            f"Saved {self.signal_type} index ({type(index).__name__}); queries: {source}"
        )
        print(f"Queries executed: {self.num_queries}")
        print(f"Total query time: {elapsed:.6f} s")
        print(f"Mean query time: {elapsed * 1000 / self.num_queries:.6f} ms/query")
        print(f"Returned entries: {returned}")

    def _benchmark(
        self, index: SignalTypeIndex[t.Any], next_query: t.Callable[[], str]
    ) -> tuple[float, int]:
        """
        Time query calls and result consumption, not query generation or loading.

        Bound the number of prepared queries; don't retain returned payloads.
        """
        elapsed = 0.0
        returned = 0
        for offset in range(0, self.num_queries, _QUERY_BATCH_SIZE):
            size = min(_QUERY_BATCH_SIZE, self.num_queries - offset)
            queries = [next_query() for _ in range(size)]
            started = perf_counter()
            for query in queries:
                returned += sum(1 for _ in index.query(query))
            elapsed += perf_counter() - started
        return elapsed, returned
