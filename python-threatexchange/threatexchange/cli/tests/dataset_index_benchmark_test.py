# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path
import random
import re
import threading
import typing as t

import pytest

from threatexchange.cli import dataset_index_benchmark_cmd as benchmark
from threatexchange.cli.cli_state import CliIndexStore
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.signal_type.index import (
    IndexMatch,
    SignalSimilarityInfo,
    SignalTypeIndex,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.signal_base import SimilarityLevel
from threatexchange.signal_type.trend_query import TrendQueryIndex, TrendQuerySignal
from threatexchange.signal_type.url import URLSignal

ARGS = ("dataset", "index-benchmark")


def test_benchmark_uses_selected_saved_index(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = tmp_path / "index"
    folder.mkdir()
    store = CliIndexStore(folder)
    url = "https://example.invalid/synthetic"
    monkeypatch.setattr(
        URLSignal, "get_random_signal", classmethod(lambda cls, rng=None: url)
    )
    store.store(URLSignal, URLSignal.get_index_cls().build([(url, 1)]))
    store.store(VideoMD5Signal, VideoMD5Signal.get_index_cls().build([]))
    before = {path.name: path.read_bytes() for path in folder.iterdir()}

    out = te_cli.cli_call(*ARGS, "url", "-q", "3")
    assert "queries: synthetic" in out
    assert "Queries executed: 3\n" in out
    assert " ms/query\n" in out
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
    CliIndexStore(folder).store(TrendQuerySignal, TrendQueryIndex.build([(first, 1)]))

    out = te_cli.cli_call(*ARGS, "trend_query", "--num-queries", "3")
    assert "queries: repeated examples" in out
    warnings = [
        line
        for line in capsys.readouterr().err.splitlines()
        if line.startswith("Warning:")
    ]
    assert warnings == [
        "Warning: trend_query does not implement a random signal generator, "
        "querying based on the 2 example signals."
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
    store = CliIndexStore(folder)
    index_cls = URLSignal.get_index_cls()
    store.store(URLSignal, index_cls.build([]))
    saved = folder / "url.index"
    before = saved.read_bytes()
    build = index_cls.build
    build_inputs = []

    def track_build(entries: t.Iterable[tuple[str, int]]) -> SignalTypeIndex[int]:
        build_inputs.append(list(entries))
        return build(build_inputs[-1])

    def fail_load(*_args: object) -> t.NoReturn:
        pytest.fail("temporary benchmark tried to load a saved index")

    monkeypatch.setattr(CliIndexStore, "load", fail_load)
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
    assert list(folder.iterdir()) == [saved]
    assert saved.read_bytes() == before
    assert not list((tmp_path / "fetched").iterdir())


def _url_dataset(seed: int, size: int) -> list[str]:
    """What the command should generate for `--seed seed` and this dataset size."""
    rng = random.Random(seed)
    return [URLSignal.get_random_signal(rng) for _ in range(size)]


def _track_builds(
    monkeypatch: pytest.MonkeyPatch, index_cls: t.Any
) -> list[list[tuple[str, int]]]:
    inputs: list[list[tuple[str, int]]] = []
    build = index_cls.build

    def track_build(entries: t.Iterable[tuple[str, int]]) -> t.Any:
        inputs.append(list(entries))
        return build(inputs[-1])

    monkeypatch.setattr(index_cls, "build", track_build)
    return inputs


def _track_queries(monkeypatch: pytest.MonkeyPatch, index_cls: t.Any) -> list[str]:
    queries: list[str] = []
    query = index_cls.query

    def track_query(self: t.Any, hash: str) -> t.Any:
        queries.append(hash)
        return query(self, hash)

    monkeypatch.setattr(index_cls, "query", track_query)
    return queries


def test_seed_makes_dataset_reproducible(
    te_cli: ThreatExchangeCLIE2eHelper, monkeypatch: pytest.MonkeyPatch
) -> None:
    index_cls = URLSignal.get_index_cls()
    builds = _track_builds(monkeypatch, index_cls)
    queries = _track_queries(monkeypatch, index_cls)

    for seed in ("7", "7", "8"):
        out = te_cli.cli_call(*ARGS, "url", "-b", "3", "-q", "3", "--seed", seed)
        assert f"Seed: {seed}\n" in out
        assert "using random seed" not in out

    assert [[h for h, _ in entries] for entries in builds] == [
        _url_dataset(7, 3),
        _url_dataset(7, 3),
        _url_dataset(8, 3),
    ]
    # URLs can't generate similar signals, so queries are the dataset itself
    assert queries == [h for entries in builds for h, _ in entries]


def test_unseeded_run_reports_a_seed_that_reproduces_it(
    te_cli: ThreatExchangeCLIE2eHelper,
) -> None:
    out = te_cli.cli_call(*ARGS, "url", "-b", "3", "-q", "3")
    match = re.search(r"^using random seed of\s+(\d+)$", out, re.M)
    assert match is not None
    seed = match.group(1)
    assert re.search(rf"^use --seed\s+{seed}\s+to rerun", out, re.M)
    assert not re.search(r"^Seed:", out, re.M)


def test_seeded_run_reports_the_seed(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    seed = "7"

    out = te_cli.cli_call(*ARGS, "url", "-b", "3", "-q", "3", "--seed", seed)
    assert not re.search(rf"^use --seed\s+{seed}\s+to rerun", out, re.M)
    assert re.search(r"^Seed:", out, re.M)


@pytest.mark.parametrize(
    ("build", "queries"),
    [(3, 3), (5, 3), (2, 5)],
    ids=["equal", "more-build-than-queries", "more-queries-than-build"],
)
def test_build_and_queries_come_from_one_dataset(
    te_cli: ThreatExchangeCLIE2eHelper,
    monkeypatch: pytest.MonkeyPatch,
    build: int,
    queries: int,
) -> None:
    index_cls = URLSignal.get_index_cls()
    builds = _track_builds(monkeypatch, index_cls)
    queried = _track_queries(monkeypatch, index_cls)

    out = te_cli.cli_call(
        *ARGS, "url", "-b", str(build), "-q", str(queries), "--seed", "3"
    )

    dataset = _url_dataset(3, max(build, queries))
    assert builds == [[(h, i) for i, h in enumerate(dataset[:build])]]
    assert queried == dataset[:queries]
    assert f"Build inputs: {build}\n" in out
    assert f"Queries executed: {queries}\n" in out


def test_saved_index_queries_generated_dataset(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    folder = tmp_path / "index"
    folder.mkdir()
    CliIndexStore(folder).store(
        URLSignal, URLSignal.get_index_cls().build([("https://x.invalid/", 1)])
    )
    queried = _track_queries(monkeypatch, URLSignal.get_index_cls())

    out = te_cli.cli_call(*ARGS, "url", "-q", "4", "--seed", "11")

    assert queried == _url_dataset(11, 4)
    assert "Saved url index" in out
    assert "Build inputs" not in out
    assert "Signal generation and build time" not in out
    # URLs have no similar signal generator, so there is no match reporting
    assert "Returned entries" not in out
    assert "Match rate" not in out
    assert re.search(r"^Approximate index size: [\d,]+KB$", out, re.M)


def test_similar_signals_become_queries(
    te_cli: ThreatExchangeCLIE2eHelper, monkeypatch: pytest.MonkeyPatch
) -> None:
    rng = random.Random(1)
    dataset = [PdqSignal.get_random_signal(rng) for _ in range(4)]
    similar_calls: list[tuple[str, SimilarityLevel]] = []
    similar_results: list[str] = []
    get_similar = PdqSignal.get_similar_signal

    def track_similar(
        cls: type[PdqSignal], signal_str: str, *, similarity: SimilarityLevel
    ) -> str:
        similar_calls.append((signal_str, similarity))
        similar_results.append(get_similar(signal_str, similarity=similarity))
        return similar_results[-1]

    monkeypatch.setattr(PdqSignal, "get_similar_signal", classmethod(track_similar))
    builds = _track_builds(monkeypatch, PdqSignal.get_index_cls())
    queried = _track_queries(monkeypatch, PdqSignal.get_index_cls())

    out = te_cli.cli_call(*ARGS, "pdq", "-b", "4", "-q", "3", "--seed", "1")

    assert [h for h, _ in builds[0]] == dataset
    # Queries are derived from the first -q entries of the dataset...
    assert similar_calls == [(h, SimilarityLevel.CLOSE) for h in dataset[:3]]
    # ...and it's the derived signals that are queried, not the originals
    assert queried == similar_results
    assert not set(queried) & set(dataset)
    # Each close signal should still match the entry it came from
    match = re.search(r"^Returned entries: (\d+)$", out, re.M)
    assert match is not None and int(match.group(1)) >= 3
    assert re.search(r"^Match rate: \d+\.\d+%$", out, re.M)


@pytest.mark.parametrize(
    ("build", "queries"), [(5, 3), (2, 7)], ids=["build-larger", "queries-larger"]
)
def test_benchmark_cycles_examples_to_dataset_size(
    te_cli: ThreatExchangeCLIE2eHelper,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    build: int,
    queries: int,
) -> None:
    first = '{"and":[{"or":["first"]}],"not":[]}'
    second = '{"and":[{"or":["second"]}],"not":[]}'
    monkeypatch.setattr(
        TrendQuerySignal, "get_examples", staticmethod(lambda: [first, second])
    )
    builds = _track_builds(monkeypatch, TrendQueryIndex)
    queried = _track_queries(monkeypatch, TrendQueryIndex)

    out = te_cli.cli_call(
        *ARGS, "trend_query", "-b", str(build), "-q", str(queries), "--seed", "1"
    )

    dataset = [first, second] * 4
    assert builds == [[(h, i) for i, h in enumerate(dataset[:build])]]
    assert queried == dataset[:queries]
    assert "Synthetic trend_query index" in out
    assert "queries: repeated examples" in out
    # There is no generator, so there is no seed to report
    assert "Seed:" not in out
    assert "Warning: trend_query does not implement" in capsys.readouterr().err


def test_benchmark_times_only_query_iteration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queried: list[str] = []

    class FakeIndex(SignalTypeIndex[int]):
        def query(self, query: str) -> t.Sequence[IndexMatch[int]]:
            queried.append(query)
            matches = [IndexMatch[int](SignalSimilarityInfo(), 1)] * len(query)
            return matches

    readings = iter([10.0, 12.5])
    monkeypatch.setattr(benchmark, "perf_counter", lambda: next(readings))
    command = benchmark.IndexBenchmarkCommand(URLSignal, 3)
    # The progress thread would also read the clock
    monkeypatch.setattr(command, "start_logger", lambda *_args: None)
    monkeypatch.setattr(command, "stop_logger", lambda: None)

    assert command._benchmark(FakeIndex(), ["a", "bb", "ccc"]) == (2.5, 6)
    assert queried == ["a", "bb", "ccc"]


@pytest.mark.parametrize(
    ("numerator", "denominator", "expected"),
    [(None, None, "Working"), (1, 4, "Working: 25.00%")],
)
def test_runtime_logger_reports_progress(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    numerator: int | None,
    denominator: int | None,
    expected: str,
) -> None:
    command = benchmark.IndexBenchmarkCommand(URLSignal, 1)
    command.stop_event = threading.Event()
    command.logger_numerator = numerator
    command.logger_denominator = denominator
    ticks = iter([0.0, 6.0])

    def clock() -> float:
        try:
            return next(ticks)
        except StopIteration:
            # Stop after the first message
            command.stop_event.set()
            return 6.0

    monkeypatch.setattr(benchmark, "perf_counter", clock)
    command.runtime_logger("Working")
    assert capsys.readouterr().out == expected + "\n"


def test_runtime_logger_is_quiet_before_five_seconds(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    command = benchmark.IndexBenchmarkCommand(URLSignal, 1)
    command.stop_event = threading.Event()
    command.logger_numerator = command.logger_denominator = None
    monkeypatch.setattr(benchmark, "perf_counter", lambda: 4.9)
    # Make the wait return as if one second passed, and then stop
    monkeypatch.setattr(
        command.stop_event, "wait", lambda _timeout: command.stop_event.set()
    )
    command.runtime_logger("Working")
    assert capsys.readouterr().out == ""


def test_stop_logger_stops_thread_and_resets_progress() -> None:
    command = benchmark.IndexBenchmarkCommand(URLSignal, 1)
    command.start_logger("Working", 1, 4)
    event = command.stop_event
    assert not event.is_set()
    command.stop_logger()
    assert event.is_set()
    assert command.logger_numerator is None
    assert command.logger_denominator is None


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
    ],
)
def test_benchmark_invalid_arguments(
    te_cli: ThreatExchangeCLIE2eHelper, args: tuple[str, ...], message: str | None
) -> None:
    te_cli.assert_cli_usage_error((*ARGS, *args), message)
