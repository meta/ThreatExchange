# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path
import random
import re
import typing as t

import pytest

from threatexchange.cli import dataset_index_benchmark_cmd as benchmark
from threatexchange.cli.storage.signal_type_index_store import (
    FileSignalTypeIndexStore,
)
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.signal_type.index import (
    IndexMatch,
    SignalSimilarityInfo,
    SignalTypeIndex,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.trend_query import TrendQueryIndex, TrendQuerySignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import SignalTypeIndexBuildCheckpoint

ARGS = ("dataset", "index-benchmark")


def _store(folder: Path, signal_type: t.Any, index: SignalTypeIndex) -> None:
    FileSignalTypeIndexStore(folder).store_signal_type_index(
        signal_type, index, SignalTypeIndexBuildCheckpoint.get_empty()
    )


def test_benchmark_uses_selected_saved_index(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = tmp_path / "index"
    folder.mkdir()
    url = "https://example.invalid/synthetic"
    monkeypatch.setattr(URLSignal, "get_random_signal", classmethod(lambda cls: url))
    _store(folder, URLSignal, URLSignal.get_index_cls().build([(url, 1)]))
    _store(folder, VideoMD5Signal, VideoMD5Signal.get_index_cls().build([]))
    before = {path.name: path.read_bytes() for path in folder.iterdir()}

    out = te_cli.cli_call(*ARGS, "url", "-q", "3")
    assert "queries: synthetic" in out
    assert "Queries executed: 3\n" in out
    assert " ms/query\n" in out
    assert "Returned entries: 3\n" in out
    assert "Warning:" not in capsys.readouterr().err
    assert {path.name: path.read_bytes() for path in folder.iterdir()} == before
    te_cli.assert_cli_usage_error((*ARGS, "pdq"), "No saved index for pdq")
    assert {path.name: path.read_bytes() for path in folder.iterdir()} == before


def test_benchmark_missing_index_uses_normal_startup(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path
) -> None:
    te_cli.assert_cli_usage_error((*ARGS, "pdq"), "No saved index for pdq")
    assert (tmp_path / "config.json").is_file()
    assert (tmp_path / "collab_configs").is_dir()
    assert (tmp_path / "index").is_dir()
    assert (tmp_path / "fetched").is_dir()
    assert not list((tmp_path / "fetched").iterdir())
    assert not list((tmp_path / "index").iterdir())


def test_benchmark_cycles_examples(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    first = '{"and":[{"or":["first"]}],"not":[]}'
    second = '{"and":[{"or":["second"]}],"not":[]}'
    monkeypatch.setattr(
        TrendQuerySignal, "get_examples", staticmethod(lambda: [first, second])
    )
    folder = tmp_path / "index"
    folder.mkdir()
    _store(folder, TrendQuerySignal, TrendQueryIndex.build([(first, 1)]))

    out = te_cli.cli_call(*ARGS, "trend_query", "--num-queries", "3")
    assert "queries: repeated examples" in out
    assert "Returned entries: 2\n" in out
    warnings = [
        line
        for line in capsys.readouterr().err.splitlines()
        if line.startswith("Warning:")
    ]
    assert warnings == [
        "Warning: trend_query does not implement a random signal generator, "
        "querying using the 2 example signals."
    ]
    monkeypatch.setattr(TrendQuerySignal, "get_examples", staticmethod(list))
    te_cli.assert_cli_usage_error((*ARGS, "trend_query"), "no example signals")


def test_benchmark_builds_and_queries_temporary_index(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    folder = tmp_path / "index"
    folder.mkdir()
    url = "https://example.invalid/synthetic"
    index_cls = URLSignal.get_index_cls()
    _store(folder, URLSignal, index_cls.build([]))
    saved = folder / "url.index2"
    before = saved.read_bytes()
    build = index_cls.build
    build_inputs = []

    def track_build(entries: t.Iterable[tuple[str, int]]) -> SignalTypeIndex[int]:
        build_inputs.append(list(entries))
        return build(build_inputs[-1])

    def fail_load(*_args: object) -> t.NoReturn:
        pytest.fail("temporary benchmark tried to load a saved index")

    monkeypatch.setattr(
        FileSignalTypeIndexStore, "get_current_signal_type_index", fail_load
    )
    monkeypatch.setattr(index_cls, "build", track_build)
    monkeypatch.setattr(
        URLSignal, "get_random_signal", classmethod(lambda cls, rng=None: url)
    )
    out = te_cli.cli_call(*ARGS, "url", "-b", "4", "-q", "3")

    assert build_inputs == [[(url, i) for i in range(4)]]
    assert "Synthetic url index" in out
    assert "Build inputs: 4\n" in out
    assert re.search(r"^Signal generation and build time: \d+\.\d+ s$", out, re.M)
    assert re.search(r"^Mean query time: \d+\.\d+ ms/query$", out, re.M)
    assert "Queries executed: 3\n" in out
    assert "Returned entries: 12\n" in out
    assert list(folder.iterdir()) == [saved]
    assert saved.read_bytes() == before
    assert not list((tmp_path / "fetched").iterdir())


def test_seeded_build_and_queries_are_independent(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generate = URLSignal.get_random_signal
    streams: dict[random.Random, list[str]] = {}

    def track_signal(cls: type[URLSignal], rng: random.Random) -> str:
        value = generate(rng)
        streams.setdefault(rng, []).append(value)
        return value

    monkeypatch.setattr(URLSignal, "get_random_signal", classmethod(track_signal))

    def run(count: str) -> list[list[str]]:
        streams.clear()
        out = te_cli.cli_call(
            *ARGS, "url", "--build-with-num-signals", count, "--seed", "0", "-q", "3"
        )
        assert "Seed: 0\n" in out
        return list(streams.values())

    first_build, first_queries = run("3")
    assert first_build != first_queries
    assert run("3") == [first_build, first_queries]
    larger_build, same_queries = run("5")
    assert larger_build[:3] == first_build
    assert same_queries == first_queries
    assert not list((tmp_path / "index").iterdir())


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ((), None),
        (("unknown",), None),
        (("url", "-q", "0"), "must be a positive integer"),
        (("url", "-q", "-1"), "must be a positive integer"),
        (("url", "-q", "many"), None),
        (("url", "-b", "0"), "--build-with-num-signals must be a positive integer"),
        (("url", "-b", "-1"), "--build-with-num-signals must be a positive integer"),
        (("url", "-b", "many"), None),
        (("url", "-b"), None),
        (("url", "--seed", "many"), None),
        (("trend_query", "-b", "5"), "does not implement a random signal generator"),
    ],
)
def test_benchmark_invalid_arguments(
    te_cli: ThreatExchangeCLIE2eHelper, args: tuple[str, ...], message: str | None
) -> None:
    te_cli.assert_cli_usage_error((*ARGS, *args), message)


def test_benchmark_times_query_iteration_not_generation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    readings = iter([0.0, 1.5, 3.0, 3.5])

    def clock() -> float:
        events.append("clock")
        return next(readings)

    def generate() -> str:
        events.append("generate")
        return "example"

    class LazyIndex(SignalTypeIndex[int]):
        def query(self, query: str) -> t.Sequence[IndexMatch[int]]:
            events.append("query")

            def results() -> t.Iterator[IndexMatch[int]]:
                events.append("consume")
                yield IndexMatch[int](SignalSimilarityInfo(), 1)

            return t.cast(t.Sequence[IndexMatch[int]], results())

    monkeypatch.setattr(benchmark, "perf_counter", clock)
    monkeypatch.setattr(benchmark, "_QUERY_BATCH_SIZE", 2)
    command = benchmark.IndexBenchmarkCommand(URLSignal, 3)
    assert command._benchmark(LazyIndex(), generate) == (2.0, 3)
    assert events == [
        "generate",
        "generate",
        "clock",
        "query",
        "consume",
        "query",
        "consume",
        "clock",
        "generate",
        "clock",
        "query",
        "consume",
        "clock",
    ]
