# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Helpers for the dbm files the CLI keeps its larger state in.
"""

import contextlib
import dbm
import pathlib
import typing as t

# The files a dbm at some path may be made of, by backend
_DBM_FILE_SUFFIXES = ("", ".db", ".dir", ".pag", ".dat", ".bak", "-wal", "-shm")


def delete_dbm(path: pathlib.Path) -> None:
    """
    Delete the dbm at path, if any.

    The db is first emptied, so if deleting its files is interrupted, what
    is left is an empty db, rather than some of its records.
    """
    if not path.parent.is_dir():
        return
    if dbm.whichdb(str(path)):
        dbm.open(str(path), "n").close()
    for suffix in _DBM_FILE_SUFFIXES:
        path.with_name(path.name + suffix).unlink(missing_ok=True)


def iter_dbm_items(
    open_db: t.Callable[[], t.Any], batch_size: int = 100
) -> t.Iterator[t.Tuple[bytes, bytes]]:
    """
    Iterate a dbm's items without holding it open while yielding.

    Some dbm backends (e.g. dbm.gnu) take an exclusive lock, so a generator
    that yields with the db open would make any store call by the caller
    that reopens the same file fail. Instead, snapshot the keys, then read
    values in batches, closing the db before yielding each batch. Keys
    deleted mid-iteration are skipped.

    Note: for backends other than dbm.gnu, this loads every key into memory
    up front, which may not be ideal for large dbs. The generic dbm interface
    has no ordered or resumable iteration, so avoiding this likely needs a
    different backend. dbm.gnu can resume iteration from a key, so it uses
    _iter_gdbm_items instead, which only holds one batch in memory.
    """
    batch_size = max(batch_size, 1)
    with open_db() as db:
        if hasattr(db, "nextkey"):
            keys = None
        else:
            keys = list(db.keys())
    if keys is None:
        yield from _iter_gdbm_items(open_db, batch_size)
        return
    for i in range(0, len(keys), batch_size):
        with open_db() as db:
            batch = [(k, db.get(k)) for k in keys[i : i + batch_size]]
        for k, v in batch:
            if v is not None:
                yield k, v


def _iter_gdbm_items(
    open_db: t.Callable[[], t.Any], batch_size: int
) -> t.Iterator[t.Tuple[bytes, bytes]]:
    """
    Iterate a dbm.gnu db's items, holding only one batch in memory.

    Like iter_dbm_items, the db is closed before yielding each batch. Each
    batch resumes with nextkey() from the last key read, which gdbm supports
    across a close and reopen.

    The order is gdbm's hash order, not sorted. If the db is written to while
    iterating, gdbm may reorganize its buckets, so keys can be skipped or
    repeated. If the last key of a batch is deleted while iterating, there is
    nothing to resume from, so this raises rather than silently stopping.
    """
    last: t.Optional[bytes] = None
    while True:
        batch: t.List[t.Tuple[bytes, bytes]] = []
        with open_db() as db:
            if last is None:
                key = db.firstkey()
            elif last not in db:
                raise RuntimeError(
                    f"Key {last!r} was deleted mid-iteration, can't resume"
                )
            else:
                key = db.nextkey(last)
            while key is not None and len(batch) < batch_size:
                batch.append((key, db[key]))
                key = db.nextkey(key)
        yield from batch
        if key is None:
            return
        last = batch[-1][0]


@contextlib.contextmanager
def dbm_transaction(db: t.Any) -> t.Iterator[None]:
    """
    Make the writes to an open dbm one transaction, if its backend has them.

    dbm.sqlite3, the default since Python 3.13, commits and syncs to disk on
    every write, which takes milliseconds each. It has no public way to batch
    writes, so this uses its private _execute. If that's ever gone, writes
    still work, only slowly. An exception rolls the writes back.

    The other backends have no transactions and don't sync every write, so
    for them this does nothing.
    """
    execute = None
    if type(db).__module__ == "dbm.sqlite3":
        execute = getattr(db, "_execute", None)
    if execute is None:
        yield
        return
    execute("BEGIN IMMEDIATE")
    try:
        yield
        execute("COMMIT")
    except BaseException:
        # sqlite may have already rolled back, depending on the error
        with contextlib.suppress(*dbm.error):
            execute("ROLLBACK")
        raise


class BufferedDbm:
    """
    Holds writes to an open dbm in memory, where reads through this see them.

    Nothing is written until write_puts and write_deletes are called, so the
    caller decides the order, which matters when writing to several dbms.
    """

    def __init__(self, db: t.Any) -> None:
        self._db = db
        self._puts: t.Dict[bytes, bytes] = {}
        self._deletes: t.Set[bytes] = set()

    @staticmethod
    def _to_bytes(val: t.Union[str, bytes]) -> bytes:
        return val.encode() if isinstance(val, str) else val

    def get(
        self, key: t.Union[str, bytes], default: t.Optional[bytes] = None
    ) -> t.Optional[bytes]:
        key = self._to_bytes(key)
        if key in self._puts:
            return self._puts[key]
        if key in self._deletes:
            return default
        return t.cast(t.Optional[bytes], self._db.get(key, default))

    def __setitem__(self, key: t.Union[str, bytes], val: t.Union[str, bytes]) -> None:
        key = self._to_bytes(key)
        self._deletes.discard(key)
        self._puts[key] = self._to_bytes(val)

    def __delitem__(self, key: t.Union[str, bytes]) -> None:
        """Unlike a dbm's, doesn't raise if the key is missing."""
        key = self._to_bytes(key)
        self._puts.pop(key, None)
        self._deletes.add(key)

    def write_puts(self) -> None:
        for key, val in self._puts.items():
            self._db[key] = val

    def write_deletes(self) -> None:
        for key in self._deletes:
            # Missing if it was only ever added in the buffer
            with contextlib.suppress(KeyError):
                del self._db[key]
