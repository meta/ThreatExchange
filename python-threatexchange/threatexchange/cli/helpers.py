# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Common helpers for the CLI

Could have been called "common.py"
"""

import argparse
import logging
import pathlib
import requests
import shutil
import sys
import tempfile
import typing as t

from threatexchange.storage.interfaces import SignalQueryHistoryRecord


class FlexInputAction(argparse.Action):
    """
    Argparse action to accept matching inputs in a variety of forms

    The formats are accepted:
      1. Filename
      2. URL to static resource
      3. If `--` is passed in, the remainder is interpreted as text
      4. If empty, reads from stidin.

    Use with nargs=argparse.REMAINDER for best results, which gives you
    equivalence between:

    $ echo "Some text" > file.txt; cmd file.txt
    $ echo "Some text" | cmd
    $ cmd -- Some text
    """

    def __call__(
        self,
        _parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | t.Sequence[t.Any] | None,
        _option_string: str | None = None,
    ) -> None:
        args: list[str] = list(values or [])
        if not args:
            raise argparse.ArgumentError(self, "this argument is required")
        # We have special behavior for -- but argparse sometimes eats it during parsing...
        if "--" in sys.argv and sys.argv[-len(args) - 1] == "--":
            args.insert(0, "--")
        ret: list[tuple[pathlib.Path, SignalQueryHistoryRecord]] = []
        last = False
        for i, filename in enumerate(args):
            if filename.strip() == "-":
                with tempfile.NamedTemporaryFile("wb", delete=False) as tmp:
                    logging.debug("Writing stdin to %s", tmp.name)
                    shutil.copyfileobj(sys.stdin.buffer, tmp)
                filename = tmp.name
                kind = "stdin"
            elif filename.strip() == "--":
                # We could also just open this as a series of streams and seek() them
                with tempfile.NamedTemporaryFile("w", delete=False) as tmp2:
                    logging.debug("Writing -- to %s", tmp2.name)
                    tmp2.write(" ".join(args[i + 1 :]))
                filename = tmp2.name
                kind = "raw_text"
                last = True
            elif filename.startswith(("http://", "https://")):
                resp = requests.get(filename, allow_redirects=True)
                resp.raise_for_status()
                with tempfile.NamedTemporaryFile("wb", delete=False) as tmp:
                    logging.debug("Writing -- to %s", tmp.name)
                    tmp.write(resp.content)
                filename = tmp.name
                kind = "url"
            else:
                kind = "file"
            path = pathlib.Path(filename)
            if not path.is_file():
                raise argparse.ArgumentError(self, f"no such file {path}")
            ret.append((path, SignalQueryHistoryRecord(kind, str(path.absolute()), {})))
            if last:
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
