# Copyright (c) Meta Platforms, Inc. and affiliates.

import dbm
import os
from pathlib import Path
import subprocess
import sys
import typing as t

import pytest

from threatexchange.cli import dataset_index_benchmark_cmd as benchmark
from threatexchange.cli.cli_state import CliIndexStore
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.main import inner_main
from threatexchange.signal_type.index import (
    IndexMatch,
    SignalSimilarityInfo,
    SignalTypeIndex,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.trend_query import TrendQueryIndex, TrendQuerySignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.local_dbm import STATE_VERSION, STATE_VERSION_FILENAME


def _snapshot(state: Path) -> dict[Path, bytes | None]:
    if not state.exists():
        return {}
    return {
        path.relative_to(state): None if path.is_dir() else path.read_bytes()
        for path in (state, *state.rglob("*"))
    }


def _cli(state: Path, *args: str) -> subprocess.CompletedProcess[str]:
    before = _snapshot(state)
    completed = subprocess.run(
        [sys.executable, "-m", "threatexchange.cli.main", *args],
        env={**os.environ, "TX_STATEDIR": str(state), "TX_VERBOSE": "0"},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert _snapshot(state) == before
    return completed


def _store(state: Path) -> CliIndexStore:
    folder = state / "index"
    folder.mkdir(parents=True)
    return CliIndexStore(folder)


def test_cli_benchmarks_saved_index(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = _store(state)
    store.store(VideoMD5Signal, VideoMD5Signal.get_index_cls().build([]))
    # A second saved index is present, but has a different concrete class.
    store.store(TrendQuerySignal, TrendQueryIndex.build([]))

    result = _cli(state, "dataset", "index-benchmark", "video_md5", "-q", "3")
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert (
        "Saved video_md5 index (TrivialSignalTypeIndex); queries: synthetic"
        in result.stdout
    )
    assert "Queries executed: 3\n" in result.stdout
    assert " s\n" in result.stdout and " ms/query\n" in result.stdout
    assert "Returned entries: 0\n" in result.stdout


def test_cli_repeats_trend_query_examples(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = _store(state)
    # The input is serialized JSON treated as text. This rule deliberately
    # matches wording in that JSON, not a sample user text.
    store.store(
        TrendQuerySignal,
        TrendQueryIndex.build([('{"and":[{"or":["basketball"]}],"not":[]}', 123)]),
    )
    (state / "config.json").write_text("{}")
    with dbm.open(str(state / "content_type"), "c") as existing_db:
        existing_db["text"] = b'{"enabled": false}'
    result = _cli(
        state, "dataset", "index-benchmark", "trend_query", "--num-queries", "7"
    )
    assert result.returncode == 0, result.stderr
    assert len(result.stderr.splitlines()) == 1
    assert "cycling example signals" in result.stderr
    assert "not representative content" in result.stderr
    assert "queries: repeated examples" in result.stdout
    assert "Returned entries: 7\n" in result.stdout


@pytest.mark.parametrize(
    ("args", "diagnostic"),
    [
        ((), "signal_type"),
        (("unknown",), "invalid choice"),
        (("url", "-q", "0"), "expected a positive integer"),
        (("url", "-q", "-1"), "expected a positive integer"),
        (("url", "-q", "many"), "expected a positive integer"),
        (("url", "-b", "5"), "unrecognized arguments"),
        (("url",), "No saved index for url"),
    ],
)
def test_cli_errors_leave_missing_state_absent(
    tmp_path: Path, args: tuple[str, ...], diagnostic: str
) -> None:
    state = tmp_path / "missing"
    result = _cli(state, "dataset", "index-benchmark", *args)
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""
    assert diagnostic in result.stderr
    assert "Traceback" not in result.stderr
    assert not state.exists()


def test_factory_reset_cannot_mutate_benchmark_state(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = _store(state)
    store.store(URLSignal, URLSignal.get_index_cls().build([]))
    result = _cli(state, "--factory-reset", "dataset", "index-benchmark", "url")
    assert result.returncode == 2
    assert "cannot be combined" in result.stderr


@pytest.mark.parametrize("corrupt", [True, False])
def test_cli_rejects_unusable_saved_index(tmp_path: Path, corrupt: bool) -> None:
    state = tmp_path / "state"
    store = _store(state)
    url_index = store.dir / "url.index"
    if corrupt:
        url_index.write_bytes(b"not an index")
    else:
        with url_index.open("wb") as handle:
            TrendQueryIndex.build([]).serialize(handle)
    result = _cli(state, "dataset", "index-benchmark", "url")
    assert result.returncode == 2, result.stderr
    assert result.stdout == ""
    assert result.stderr == (
        "Could not load the saved index for url\n"
        if corrupt
        else "Saved index for url is not a TrivialSignalTypeIndex\n"
    )


def test_no_examples_does_not_open_dbm_or_mutate_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    store = _store(state)
    store.store(TrendQuerySignal, TrendQueryIndex.build([]))
    before = _snapshot(state)
    monkeypatch.setattr(TrendQuerySignal, "get_examples", staticmethod(lambda: []))

    def unexpected_dbm(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
        pytest.fail("benchmark startup must not open DBM")

    monkeypatch.setattr(dbm, "open", unexpected_dbm)
    with pytest.raises(CommandError, match="no example signals") as error:
        inner_main(["dataset", "index-benchmark", "trend_query"], state_dir=state)
    assert error.value.returncode == 2
    assert capsys.readouterr() == ("", "")
    assert _snapshot(state) == before


@pytest.mark.parametrize("state_is_file", [False, True])
def test_unusable_state_is_rejected_before_file_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state_is_file: bool
) -> None:
    state = tmp_path
    if state_is_file:
        state = tmp_path / "not-a-directory"
        state.write_text("")
    else:
        (state / STATE_VERSION_FILENAME).write_text(str(STATE_VERSION + 1))

    def unexpected_request(*args: t.Any, **kwargs: t.Any) -> t.NoReturn:
        pytest.fail("file argument ran before state initialization")

    monkeypatch.setattr("threatexchange.cli.helpers.requests.get", unexpected_request)
    exc_type: type[Exception] = NotADirectoryError if state_is_file else ValueError
    with pytest.raises(exc_type, match=None if state_is_file else "newer version"):
        inner_main(
            ["hash", "photo", "https://example.invalid/photo.jpg"], state_dir=state
        )


def test_timing_excludes_generation_and_consumes_lazy_results(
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
    command = benchmark.DatasetIndexBenchmarkCommand("url", 3)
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
