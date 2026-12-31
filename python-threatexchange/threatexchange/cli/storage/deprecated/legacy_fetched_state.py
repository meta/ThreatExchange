# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
The legacy CLI fetched state: every record of a collab in one pickle.

Deprecated: replaced by the records in SqliteExchangeAndBankStore. The CLI no
longer writes it, and only reads it to copy it there, once, on upgrading
(see legacy_migration.py).
"""

import logging
import pathlib
import pickle
import typing as t

from threatexchange.cli.exceptions import CommandError
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import FetchDelta, FetchDeltaTyped
from threatexchange.exchanges.signal_exchange_api import SignalExchangeAPI


class CliSimpleState:
    """Reads, or deletes, the legacy fetched state of one exchange API."""

    def __init__(
        self, api_cls: t.Type[SignalExchangeAPI], fetched_state_dir: pathlib.Path
    ) -> None:
        self.api_cls = api_cls
        self.dir = fetched_state_dir

    def collab_file(self, collab_name: str) -> pathlib.Path:
        """The file location for collaboration state"""
        return self.dir / f"{collab_name}.state.pickle"

    def exists(self, collab: CollaborationConfigBase) -> bool:
        """
        Returns true if the state file is available

        This usually means that state is available, but the file could also be
        corrupt or unparsable.
        """
        return self.collab_file(collab.name).is_file()

    def get_fetched(
        self, collab: CollaborationConfigBase
    ) -> t.Optional[FetchDeltaTyped]:
        """All stored records for a collab, with its checkpoint, if any"""
        file = self.collab_file(collab.name)
        if not file.is_file():
            return None
        try:
            with file.open("rb") as f:
                delta = pickle.load(f)

            assert isinstance(delta, FetchDelta), "Unexpected class type?"
            assert (
                delta.checkpoint.__class__ == self.api_cls.get_checkpoint_cls()
            ), f"wrong checkpoint class stored in {file}?"

            logging.debug("Loaded %s with %d records", collab.name, len(delta.updates))
        except Exception:
            logging.exception("Failed to read state for %s", collab.name)
            raise CommandError(
                f"Failed to read state for {collab.name}. "
                "You might have to delete it with `threatexchange fetch --clear`"
            )
        return delta

    def clear(self, collab: CollaborationConfigBase) -> None:
        """Delete a collaboration's state, and its directory if now empty"""
        file = self.collab_file(collab.name)
        if file.is_file():
            logging.info("Removing %s", file)
            file.unlink(missing_ok=True)
        if file.parent.is_dir():
            if next(file.parent.iterdir(), None) is None:
                logging.info("Removing directory %s", file.parent)
                file.parent.rmdir()
