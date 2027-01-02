# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Common helpers for the CLI

Could have been called "common.py"
"""

import argparse
import enum
import logging
import os
import pathlib
import re
import requests
import shutil
import sys
import tempfile
import typing as t
import urllib.parse

from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.exchanges.signal_exchange_api import TSignalExchangeAPICls
from threatexchange.signal_type.signal_base import SignalType2
from threatexchange.storage.interfaces import SignalQueryHistoryRecord

_MATCH_HISTORY_ID_RE = re.compile(
    r"m([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
)


def parse_match_history_id(arg: str) -> str | None:
    """
    Return the record id if arg is a match history id ("m" + UUID), else None.

    Only the canonical hyphenated UUID form counts. The id is lowercased to
    match how records are stored, so "mABC..." finds "abc...".
    """
    found = _MATCH_HISTORY_ID_RE.fullmatch(arg)
    return found.group(1).lower() if found else None


def restore_dashdash(args: t.Sequence[str]) -> list[str]:
    """
    Put back a leading `--` that argparse sometimes eats from a REMAINDER arg
    """
    ret = list(args)
    if ret and "--" in sys.argv and sys.argv[-len(ret) - 1] == "--":
        ret.insert(0, "--")
    return ret


def convert_to_signals(
    api_cls: TSignalExchangeAPICls,
    signal_type: t.Type[SignalType2],
    collab: CollaborationConfigBase,
    records: t.Mapping[t.Any, t.Any],
) -> t.Mapping[str, FetchedSignalMetadata]:
    """
    The signals of one type in fetched records.

    An extension's API can return its own class for a signal type, which isn't
    the CLI's if that was converted by to_signal_type2(), so this goes by name.
    """
    converted = api_cls.naive_convert_to_signal_type([signal_type], collab, records)
    for s_type, signals in converted.items():
        if s_type.get_name() == signal_type.get_name():
            return signals
    return {}


class InputKind(enum.Enum):
    """
    Where a command line input came from.

    The values are the kinds stored in SignalQueryHistoryRecord.
    """

    FILE = "file"
    URL = "url"
    STDIN = "stdin"
    RAW_TEXT = "raw_text"
    RAW_HASH = "raw_hash"  # A signal value given as an argument
    HISTORY = "history"  # A match history id, which is never stored itself


def read_flex_input(
    arg: str, rest: t.Sequence[str]
) -> tuple[pathlib.Path, InputKind] | None:
    """
    Turn one command line input into a local file, and say what kind it was

    Returns None if `arg` is not stdin (`-`), text (`--`), a URL or a file,
    so the caller can decide what else it might be. For `--`, everything in
    `rest` is joined into the text, and the caller should stop.
    """
    if arg.strip() == "-":
        with tempfile.NamedTemporaryFile("wb", delete=False) as tmp:
            logging.debug("Writing stdin to %s", tmp.name)
            shutil.copyfileobj(sys.stdin.buffer, tmp)
        return pathlib.Path(tmp.name), InputKind.STDIN
    if arg.strip() == "--":
        # We could also just open this as a series of streams and seek() them
        with tempfile.NamedTemporaryFile("w", delete=False) as tmp2:
            logging.debug("Writing -- to %s", tmp2.name)
            tmp2.write(" ".join(rest))
        return pathlib.Path(tmp2.name), InputKind.RAW_TEXT
    if arg.startswith(("http://", "https://")):
        resp = requests.get(arg, allow_redirects=True)
        resp.raise_for_status()
        # Keep the extension, so the content type can be inferred from it
        suffix = pathlib.PurePosixPath(urllib.parse.urlparse(arg).path).suffix
        with tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False) as tmp:
            logging.debug("Writing %s to %s", arg, tmp.name)
            tmp.write(resp.content)
        return pathlib.Path(tmp.name), InputKind.URL
    if is_file(arg):
        return pathlib.Path(arg), InputKind.FILE
    return None


def is_file(arg: t.Union[str, pathlib.Path]) -> bool:
    """
    Whether a CLI argument names a file. False if the OS rejects the name.

    Before Python 3.14, Path.is_file() raises OSError for a name longer than
    255 bytes (ENAMETOOLONG), and arguments that aren't files, like VPDQ
    signals or text, are often that long. os.path.isfile() returns False.
    """
    return os.path.isfile(arg)


class FlexInputAction(argparse.Action):
    """
    Argparse action to accept matching inputs in a variety of forms

    The formats are accepted:
      1. Filename
      2. URL to static resource
      3. If `--` is passed in, the remainder is interpreted as text
      4. If `-`, reads from stdin.

    Use with nargs=argparse.REMAINDER for best results, which gives you
    equivalence between:

    $ echo "Some text" > file.txt; cmd file.txt
    $ echo "Some text" | cmd -
    $ cmd -- Some text
    """

    def __call__(
        self,
        _parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | t.Sequence[t.Any] | None,
        _option_string: str | None = None,
    ) -> None:
        args = restore_dashdash(values or [])
        if not args:
            raise argparse.ArgumentError(self, "this argument is required")
        ret: list[tuple[pathlib.Path, SignalQueryHistoryRecord]] = []
        for i, arg in enumerate(args):
            read = read_flex_input(arg, args[i + 1 :])
            if read is None:
                raise argparse.ArgumentError(self, f"no such file {arg}")
            path, kind = read
            ret.append(
                (path, SignalQueryHistoryRecord(kind.value, str(path.absolute()), {}))
            )
            if kind is InputKind.RAW_TEXT:
                break

        setattr(namespace, self.dest, self._coerce_return(ret))

    def _coerce_return(
        self, parsed: list[tuple[pathlib.Path, SignalQueryHistoryRecord]]
    ) -> t.Any:
        return parsed


class FlexFilesInputAction(FlexInputAction):
    """
    Return only the files, not the history objects
    """

    def _coerce_return(
        self, parsed: list[tuple[pathlib.Path, SignalQueryHistoryRecord]]
    ) -> t.Any:
        return [t[0] for t in parsed]
