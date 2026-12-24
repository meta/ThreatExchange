# Copyright (c) Meta Platforms, Inc. and affiliates.

import argparse
from functools import partial
from inspect import getattr_static
from math import ceil
import random
import threading
from time import perf_counter, time_ns, sleep
import typing as t
import pickle

from threatexchange import common
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.command_base import Command
from threatexchange.cli.exceptions import CommandError
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import SignalType, SimilarityLevel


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

    def runtime_logger(self, log_msg: str):
        last_log = perf_counter()
        while not self.stop_event.is_set():
            if perf_counter() - last_log < 5:
                if self.stop_event.wait(1):
                    break
                continue
            if self.logger_numerator is None or self.logger_denominator is None:
                print(f"{log_msg}")
            else:
                print(f"{log_msg}: {self.logger_numerator/self.logger_denominator:.2%}")
            last_log = perf_counter()

    def start_logger(
        self, log_msg: str, numerator: int | None = None, denominator: int | None = None
    ):
        logger = threading.Thread(
            target=partial(self.runtime_logger, log_msg), daemon=True
        )
        self.stop_event = threading.Event()
        self.logger_numerator = numerator
        self.logger_denominator = denominator
        logger.start()

    def stop_logger(self):
        self.stop_event.set()
        self.logger_numerator = None
        self.logger_denominator = None

    def execute(self, settings: CLISettings) -> None:
        if self.num_queries <= 0:
            raise CommandError.user("--num-queries must be a positive integer")

        print("-------SETTING UP-------")
        name = self.signal_type.get_name()
        has_generator = getattr_static(
            self.signal_type, "get_random_signal"
        ) is not getattr_static(SignalType, "get_random_signal")
        generate = self.signal_type.get_random_signal
        generate_similar = getattr(self.signal_type, "get_similar_signal", None)
        build_count = self.build_with_num_signals
        # Use provided seed, or fetch a value to use as the seed so it can be provided to the user
        seed = self.seed
        if self.seed is None:
            seed = time_ns()
            print("using random seed of ", seed)
            print("use --seed ", seed, " to rerun with same random values")

        rng = random.Random(seed)

        # Build a dataset
        dataset_size = (
            max(self.num_queries, self.build_with_num_signals)
            if self.build_with_num_signals is not None
            else self.num_queries
        )
        next_hash: t.Callable[[], str] = generate
        source = "synthetic"

        self.signal_type.get_content_types

        if not has_generator:
            examples = self.signal_type.get_examples()
            if not examples:
                raise CommandError.user(f"{name} has no example signals to query")
            self.stderr(
                f"Warning: {name} does not implement a random signal generator, "
                f"querying based on the {len(examples)} example signals."
            )
            # scale example list to the desired dataset size
            multi = ceil(dataset_size / len(examples))
            dataset = (examples * multi)[:dataset_size]
            source = "repeated examples"
        else:
            next_hash = partial(generate, rng)
            dataset = [next_hash() for _ in range(dataset_size)]

        if build_count is None:
            index = settings.index.load(self.signal_type)
            if index is None:
                raise CommandError.user(f"No saved index for {name}")
            # Use the dataset as the query list
            query_list = dataset[: self.num_queries]
            index_source = "Saved"
        else:
            if build_count <= 0:
                raise CommandError.user(
                    "--build-with-num-signals must be a positive integer"
                )
            started = perf_counter()
            # Use the dataset to populate the index
            print("Starting index build")
            self.start_logger("Building index...")
            index = self.signal_type.get_index_cls().build(
                [(h, i) for i, h in enumerate(dataset[:build_count])]
            )
            self.stop_logger()
            print("Index built, building query set")
            # If the signal type can generate similar hashes, do that, otherwise use a subset of the dataset
            query_list = dataset[: self.num_queries]
            if generate_similar is not None:
                self.start_logger("Building query set: ", 0, self.num_queries)
                for i, value in enumerate(query_list):
                    self.logger_numerator = i
                    query_list[i] = generate_similar(
                        value, similarity=SimilarityLevel.CLOSE
                    )
                self.stop_logger()
            build_elapsed = perf_counter() - started
            index_source = "Synthetic"
            print("Queries built")
        elapsed, returned = self._benchmark(index, query_list)
        serialized_index = pickle.dumps(index)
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
        if generate_similar is not None:
            print(f"Returned entries: {returned}")
            print(f"Match rate: {returned/self.num_queries:.2%}")
        print(f"Approximate index size: {len(serialized_index) // 1024:,d}KB")

    def _benchmark(
        self, index: SignalTypeIndex[t.Any], query_list: list[str]
    ) -> tuple[float, int]:
        """Time queries and result consumption, excluding generation."""
        elapsed = 0.0
        returned = 0
        print("-------STARTING BENCHMARK-------")
        started = perf_counter()
        self.start_logger("Benchmark progress", 0, self.num_queries)
        for i, query in enumerate(query_list):
            self.logger_numerator = i
            returned += sum(1 for _ in index.query(query))
        self.stop_logger()
        elapsed += perf_counter() - started
        return elapsed, returned
