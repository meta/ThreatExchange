# Copyright (c) Meta Platforms, Inc. and affiliates.

import csv
import dbm
from hashlib import sha256
from io import StringIO
from pathlib import Path
from typing import NoReturn

import pytest

from threatexchange.cli.cli_config import CLISettings, CliState
from threatexchange.cli.cli_state import CliIndexStore, CliSimpleState
from threatexchange.cli.dataset.selection import DatasetSubcommandsImpl
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper
from threatexchange.exchanges.fetch_state import FetchCheckpointBase
from threatexchange.exchanges.impl.file_api import (
    FileCollaborationConfig,
    LocalFileSignalExchangeAPI,
)
from threatexchange.signal_type.raw_text import LevenshteinLinearSearch, RawTextSignal
from threatexchange.signal_type.signal_base import SignalType

_FIXTURE = Path(__file__).resolve().parents[3] / "tests/fixtures/cli_state/1.2.18"
_COLLAB = "CompatSmoke"
_SENTINEL = "pytx compatibility sentinel violet orchard"
_WRITER_INPUT = "/fixture-input/signals.txt"
# Trust only the reviewed bytes, not hashes supplied alongside a replacement pickle.
_STATE_DIGESTS = {
    "config.json": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    "collab_configs/CompatSmoke.json": "585b0d7648bfa57d4c20797fa9d3210d9f85e017a49700b9a5a36f015fb4377d",
    "fetched/local_file/CompatSmoke.state.pickle": "c96805aa45e33effdd85d861f0a6ea5ef1f0d36d1f93e0853856b5612f6dff50",
    "index/raw_text.index": "d41e547b3bea5299d4eac605bb4aa3f563b9db31d55cb84bb2af044d1395a9ac",
}


def _copy_vetted_state(destination: Path) -> None:
    """
    Check the complete allowlist and copy only the digest-verified state bytes.
    """
    assert _FIXTURE.is_dir() and not _FIXTURE.is_symlink()
    files = {Path(name) for name in _STATE_DIGESTS} | {Path("MANIFEST.md")}
    dirs = {p for name in files for p in name.parents if p != Path(".")}
    entries = {p.relative_to(_FIXTURE): p for p in _FIXTURE.rglob("*")}
    assert entries.keys() == files | dirs, "Historical fixture path list changed"
    for entry, path in entries.items():
        assert not path.is_symlink(), f"Unexpected symlink: {entry}"
        assert path.is_dir() if entry in dirs else path.is_file(), entry
    for name, digest in _STATE_DIGESTS.items():
        data = entries[Path(name)].read_bytes()
        assert sha256(data).hexdigest() == digest, f"Unreviewed fixture bytes: {name}"
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def _snapshot_state(
    state: Path,
    scratch_db_files: set[Path],
) -> dict[Path, tuple[str, int, int, int, int] | None]:
    """
    Compare paths and detect historical file rewrites, including identical bytes
    written back in place. The runner's empty DBM is checked logically instead.
    """
    snapshot: dict[Path, tuple[str, int, int, int, int] | None] = {}
    for path in state.rglob("*"):
        assert not path.is_symlink(), path
        rel = path.relative_to(state)
        if path.is_dir() or rel in scratch_db_files:
            if rel in scratch_db_files:
                assert path.is_file(), path
            snapshot[rel] = None
        else:
            assert path.is_file(), path
            info = path.stat()
            snapshot[rel] = (
                sha256(path.read_bytes()).hexdigest(),
                info.st_size,
                info.st_mtime_ns,
                info.st_dev,
                info.st_ino,
            )
    return snapshot


def test_reopens_previous_release_raw_text_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    _copy_vetted_state(state)
    monkeypatch.setenv("TX_STATEDIR", str(state))
    assert not Path(_WRITER_INPUT).exists()

    # Argparse currently opens an empty content-type DBM even for reads. Seed
    # it with this runner's backend, not bytes from the old release.
    db_path = str(state / "content_type")
    files_before_dbm = set(state.iterdir())
    with dbm.open(db_path, "n") as content_db:
        assert not len(content_db)
    scratch_db_files = {
        p.relative_to(state) for p in set(state.iterdir()) - files_before_dbm
    }
    backend = dbm.whichdb(db_path)
    assert backend and scratch_db_files
    before = _snapshot_state(state, scratch_db_files)

    def forbid(cls: type, name: str) -> None:
        def unexpected(*args: object, **kwargs: object) -> NoReturn:
            pytest.fail(f"Stored-state reader called {cls.__name__}.{name}")

        monkeypatch.setattr(cls, name, unexpected)

    forbid(FetchCommand, "execute")
    forbid(LocalFileSignalExchangeAPI, "fetch_iter")
    forbid(CLISettings, "_get_sample_collab")
    forbid(DatasetSubcommandsImpl, "rebuild")
    forbid(CliIndexStore, "store")
    forbid(CliIndexStore, "clear")
    forbid(CliSimpleState, "_write_state")
    forbid(CliSimpleState, "clear")

    (collab,) = CliState([LocalFileSignalExchangeAPI], state).get_all_collabs()
    assert isinstance(collab, FileCollaborationConfig)
    assert (collab.name, collab.api, collab.signal_type) == (
        _COLLAB,
        "local_file",
        "raw_text",
    )
    assert collab.enabled and collab.filename == _WRITER_INPUT
    checkpoint = CliSimpleState(
        LocalFileSignalExchangeAPI, state / "fetched/local_file"
    ).get_checkpoint(collab)
    assert type(checkpoint) is FetchCheckpointBase
    assert checkpoint.get_progress_timestamp() is None and not checkpoint.is_stale()

    # Use the actual CLI loader for both queries, including the empty result,
    # which would also be empty if the CLI silently skipped a missing index.
    load = CliIndexStore.load
    loads: list[type[SignalType]] = []

    def load_historical_index(
        store: CliIndexStore, signal_type: type[SignalType]
    ) -> LevenshteinLinearSearch:
        assert store.dir == state / "index" and signal_type is RawTextSignal
        loaded = load(store, signal_type)
        assert type(loaded) is LevenshteinLinearSearch
        loads.append(signal_type)
        return loaded

    monkeypatch.setattr(CliIndexStore, "load", load_historical_index)
    cli = ThreatExchangeCLIE2eHelper()
    cli._state_dir = state
    output = cli.cli_call("dataset", "-P", "--csv", "-s", "raw_text", "-c", _COLLAB)
    assert list(csv.reader(StringIO(output))) == [
        ["signal_type", "signal_str", "collab", "category", "tags"],
        ["raw_text", _SENTINEL, _COLLAB, "INVESTIGATION_SEED", ""],
    ]

    query = tmp_path / "query.txt"
    query.write_text(_SENTINEL, encoding="utf-8")
    match_args = ("match", "-S", "raw_text", "text", str(query))
    assert (
        cli.cli_call(*match_args).strip()
        == "raw_text 100% (CompatSmoke) INVESTIGATION_SEED"
    )
    query.write_text("zzz", encoding="utf-8")
    assert cli.cli_call(*match_args).strip() == ""
    assert loads == [RawTextSignal, RawTextSignal]

    assert _snapshot_state(state, scratch_db_files) == before
    assert dbm.whichdb(db_path) == backend
    with dbm.open(db_path, "r") as content_db:
        assert not len(content_db)
