# Copyright (c) Meta Platforms, Inc. and affiliates.

import dbm
import importlib
import pathlib
import typing as t

import pytest

from threatexchange.cli.storage.dbm_utils import delete_dbm, iter_dbm_items


def _dbm_backends() -> t.List[str]:
    """dbm backend modules available on this platform"""
    ret = []
    for name in ("dbm.gnu", "dbm.ndbm", "dbm.dumb", "dbm.sqlite3"):
        try:
            importlib.import_module(name)
        except ImportError:
            continue
        ret.append(name)
    return ret


@pytest.mark.parametrize("backend", _dbm_backends())
@pytest.mark.parametrize("batch_size", [1, 3, 100])
def test_iter_dbm_items(tmp_path: pathlib.Path, backend: str, batch_size: int) -> None:
    mod = importlib.import_module(backend)
    path = str(tmp_path / "db")

    def open_db() -> t.Any:
        return mod.open(path, "c")

    expected = {f"k{i}".encode(): f"v{i}".encode() for i in range(10)}
    with open_db() as db:
        for k, v in expected.items():
            db[k] = v

    seen = {}
    for k, v in iter_dbm_items(open_db, batch_size):
        # The db must not be held open while yielding (dbm.gnu locks it)
        with open_db() as db:
            assert db[k] == v
        assert k not in seen
        seen[k] = v
    assert seen == expected

    empty = str(tmp_path / "empty")
    assert list(iter_dbm_items(lambda: mod.open(empty, "c"), batch_size)) == []


def test_iter_gdbm_items_last_key_deleted(tmp_path: pathlib.Path) -> None:
    gnu = pytest.importorskip("dbm.gnu")
    path = str(tmp_path / "db")

    def open_db() -> t.Any:
        return gnu.open(path, "c")

    with open_db() as db:
        for i in range(4):
            db[f"k{i}".encode()] = b"v"

    it = iter_dbm_items(open_db, batch_size=2)
    next(it)
    last, _ = next(it)
    with open_db() as db:
        del db[last]
    with pytest.raises(RuntimeError, match="deleted mid-iteration"):
        next(it)


@pytest.mark.parametrize("backend", _dbm_backends())
def test_delete_dbm(tmp_path: pathlib.Path, backend: str) -> None:
    mod = importlib.import_module(backend)
    for name in ("A", "AB"):
        with mod.open(str(tmp_path / name), "c") as db:
            db[b"k"] = b"v"

    delete_dbm(tmp_path / "A")
    assert dbm.whichdb(str(tmp_path / "A")) is None
    # Only that db's files are deleted
    with dbm.open(str(tmp_path / "AB"), "r") as db:
        assert db[b"k"] == b"v"
    assert all(p.name.startswith("AB") for p in tmp_path.iterdir())

    # Missing dbs and folders are fine
    delete_dbm(tmp_path / "A")
    delete_dbm(tmp_path / "no_folder" / "A")
