# Copyright (c) Meta Platforms, Inc. and affiliates.

import argparse
from inspect import getattr_static
from itertools import cycle
from time import perf_counter
import typing as t

from threatexchange import common
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.command_base import Command
from threatexchange.cli.exceptions import CommandError
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import SignalType

_QUERY_BATCH_SIZE = 256


class IndexBenchmarkCommand(Command):
    """Time queries against the saved index for one signal type."""

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        ap.allow_abbrev = False
        ap.add_argument(
            "signal_type",
            **common.argparse_choices_pre_type_kwargs(
                sorted(s.get_name() for s in settings.get_all_signal_types()),
                settings.get_signal_type,
            ),
            help="signal type whose saved index to query",
        )
        ap.add_argument(
            "-q",
            "--num-queries",
            type=int,
            default=1000,
            help="number of queries to execute (default: %(default)s)",
        )

    def __init__(self, signal_type: type[SignalType], num_queries: int) -> None:
        self.signal_type = signal_type
        self.num_queries = num_queries

    def execute(self, settings: CLISettings) -> None:
        if self.num_queries <= 0:
            raise CommandError.user("--num-queries must be a positive integer")

        name = self.signal_type.get_name()
        index = settings.index.load(self.signal_type)
        if index is None:
            raise CommandError.user(f"No saved index for {name}")

        next_query: t.Callable[[], str] = self.signal_type.get_random_signal
        source = "synthetic"
        if getattr_static(self.signal_type, "get_random_signal") is getattr_static(
            SignalType, "get_random_signal"
        ):
            examples = self.signal_type.get_examples()
            if not examples:
                raise CommandError.user(f"{name} has no example signals to query")
            self.stderr(
                f"Warning: {name} does not implement a random signal generator, "
                f"querying using the {len(examples)} example signals."
            )
            next_query = cycle(examples).__next__
            source = "repeated examples"

        elapsed, returned = self._benchmark(index, next_query)
        print(f"Saved {name} index ({type(index).__name__}); queries: {source}")
        print(f"Queries executed: {self.num_queries}")
        print(f"Total query time: {elapsed:.6f} s")
        print(f"Mean query time: {elapsed * 1000 / self.num_queries:.6f} ms/query")
        print(f"Returned entries: {returned}")

    def _benchmark(
        self, index: SignalTypeIndex[t.Any], next_query: t.Callable[[], str]
    ) -> tuple[float, int]:
        """Time queries and result consumption, excluding generation."""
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
