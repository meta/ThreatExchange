# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
The legacy CLI fetched state: every record of a collab in one pickle.

Deprecated: replaced by the records in FileExchangeAndBankStore.
"""

import logging
import pathlib
import pickle
import typing as t

from threatexchange.cli.exceptions import CommandError
from threatexchange.exchanges import helpers
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import FetchDelta, FetchDeltaTyped
from threatexchange.exchanges.signal_exchange_api import (
    SignalExchangeAPI,
    SignalExchangeAPIWithSimpleUpdates,
)


class CliSimpleState(helpers.SimpleFetchedStateStore):
    """
    A simple on-disk storage format for the CLI.

    Ideally, it should be easy to read manually (for debugging),
    but compact enough to handle very large sets of data.
    """

    def __init__(
        self, api_cls: t.Type[SignalExchangeAPI], fetched_state_dir: pathlib.Path
    ) -> None:
        super().__init__(api_cls)
        self.dir = fetched_state_dir

    def get_fetched(
        self, collab: CollaborationConfigBase
    ) -> t.Optional[FetchDeltaTyped]:
        """All stored records for a collab, with its checkpoint, if any"""
        state = self._get_state(collab)
        return None if state.empty else state.delta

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

    def clear(self, collab: CollaborationConfigBase) -> None:
        """Delete a collaboration and its state directory"""
        super().clear(collab)
        file = self.collab_file(collab.name)
        if file.is_file():
            logging.info("Removing %s", file)
            file.unlink(missing_ok=True)
        if file.parent.is_dir():
            if next(file.parent.iterdir(), None) is None:
                logging.info("Removing directory %s", file.parent)
                file.parent.rmdir()

    def _read_state(
        self,
        collab_name: str,
    ) -> t.Optional[FetchDeltaTyped]:
        file = self.collab_file(collab_name)
        if not file.is_file():
            return None
        try:
            with file.open("rb") as f:
                delta = pickle.load(f)

            assert isinstance(delta, FetchDelta), "Unexpected class type?"
            assert (
                delta.checkpoint.__class__ == self.api_cls.get_checkpoint_cls()
            ), f"wrong checkpoint class stored in {file}?"

            logging.debug("Loaded %s with %d records", collab_name, len(delta.updates))
            return delta
        except Exception:
            logging.exception("Failed to read state for %s", collab_name)
            raise CommandError(
                f"Failed to read state for {collab_name}. "
                "You might have to delete it with `threatexchange fetch --clear`"
            )

    def _write_state(
        self,
        collab_name: str,
        delta: FetchDeltaTyped,
    ) -> None:
        file = self.collab_file(collab_name)
        if not file.parent.exists():
            file.parent.mkdir(parents=True)

        if issubclass(self.api_cls, SignalExchangeAPIWithSimpleUpdates):
            record_sanity_check = next(
                (record for record in delta.updates.values()),
                None,
            )

            if record_sanity_check is not None:
                assert (  # Not isinstance - we want exactly this class
                    record_sanity_check.__class__ == self.api_cls.get_record_cls()
                ), (
                    f"Record cls: want {self.api_cls.get_record_cls().__name__} "
                    f"got {record_sanity_check.__class__.__name__}"
                )
        tmpfile = file.with_name(f".{file.name}")
        with tmpfile.open("wb") as f:
            pickle.dump(delta, f)
        tmpfile.replace(file)
