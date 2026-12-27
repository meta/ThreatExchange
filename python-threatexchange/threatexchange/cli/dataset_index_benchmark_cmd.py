# Copyright (c) Meta Platforms, Inc. and affiliates.

import argparse
from functools import partial
from inspect import getattr_static
from itertools import cycle
import random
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
    """Time queries against a saved or synthetic index for one signal type."""

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        ap.allow_abbrev = False
        ap.add_argument(
            "signal_type",
            **common.argparse_choices_pre_type_kwargs(
                sorted(s.get_name() for s in settings.get_all_signal_types()),
                settings.get_signal_type,
            ),
            help="signal type to benchmark",
        )
        ap.add_argument(
            "-q",
            "--num-queries",
            type=int,
            default=1000,
            help="number of queries to execute (default: %(default)s)",
        )
        ap.add_argument(
            "-b",
            "--build-with-num-signals",
            type=int,
            help="build a synthetic index in memory from this many random signals",
        )
        ap.add_argument("--seed", type=int, help="seed for reproducible random signals")

    def __init__(
        self,
        signal_type: type[SignalType],
        num_queries: int,
        build_with_num_signals: int | None = None,
        seed: int | None = None,
    ) -> None:
        self.signal_type = signal_type
        self.num_queries = num_queries
        self.build_with_num_signals = build_with_num_signals
        self.seed = seed

    def execute(self, settings: CLISettings) -> None:
        if self.num_queries <= 0:
            raise CommandError.user("--num-queries must be a positive integer")

        name = self.signal_type.get_name()
        has_generator = getattr_static(
            self.signal_type, "get_random_signal"
        ) is not getattr_static(SignalType, "get_random_signal")
        generate = self.signal_type.get_random_signal
        build_count = self.build_with_num_signals
        if build_count is None:
            index = settings.indices.get_signal_type_index(self.signal_type)
            if index is None:
                # Until a full rebuild replaces it
                index = settings.legacy_index.load(self.signal_type)
            if index is None:
                raise CommandError.user(f"No saved index for {name}")
            index_source = "Saved"
        else:
            if build_count <= 0:
                raise CommandError.user(
                    "--build-with-num-signals must be a positive integer"
                )
            if not has_generator:
                raise CommandError.user(
                    f"{name} does not implement a random signal generator"
                )

            # Keep the seeded build stream distinct from the query stream.
            build_rng = random.Random(
                None if self.seed is None else f"build:{self.seed}"
            )
            started = perf_counter()
            index = self.signal_type.get_index_cls().build(
                (generate(build_rng), i) for i in range(build_count)
            )
            build_elapsed = perf_counter() - started
            index_source = "Synthetic"

        next_query: t.Callable[[], str] = generate
        source = "synthetic"
        if not has_generator:
            examples = self.signal_type.get_examples()
            if not examples:
                raise CommandError.user(f"{name} has no example signals to query")
            self.stderr(
                f"Warning: {name} does not implement a random signal generator, "
                f"querying using the {len(examples)} example signals."
            )
            next_query = cycle(examples).__next__
            source = "repeated examples"
        elif self.seed is not None:
            next_query = partial(generate, random.Random(self.seed))

        elapsed, returned = self._benchmark(index, next_query)
        print(
            f"{index_source} {name} index ({type(index).__name__}); queries: {source}"
        )
        if build_count is not None:
            print(f"Build inputs: {build_count}")
            print(f"Signal generation and build time: {build_elapsed:.6f} s")
        if self.seed is not None and has_generator:
            print(f"Seed: {self.seed}")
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
