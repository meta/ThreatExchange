# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

import pytest

from threatexchange.cli.storage import sqlite_db


@pytest.fixture(autouse=True)
def _close_dbs(monkeypatch: pytest.MonkeyPatch) -> t.Iterator[None]:
    """Close the dbs a test opens, as pytest fails on unclosed ones"""
    opened = []
    connect = sqlite_db.connect

    def tracked(path: t.Any) -> t.Any:
        opened.append(connect(path))
        return opened[-1]

    monkeypatch.setattr(sqlite_db, "connect", tracked)
    yield
    for db in opened:
        db.close()
