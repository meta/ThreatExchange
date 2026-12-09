# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import logging
import pathlib
import typing as t

from dacite import WrongTypeError

from threatexchange.exchanges import collab_config
from threatexchange.exchanges.signal_exchange_api import SignalExchangeAPI
from threatexchange.utils import dataclass_json


class FileCollaborationConfigStore(collab_config.CollaborationConfigStoreBase):
    """Resolve CLI collaboration configs from JSON files under a CLI state directory."""

    def __init__(
        self,
        fetch_types: t.List[t.Union[SignalExchangeAPI, t.Type[SignalExchangeAPI]]],
        state_dir: pathlib.Path,
    ) -> None:
        self._dir = state_dir.expanduser()
        self._name_to_ctype = {ft.get_name(): ft.get_config_cls() for ft in fetch_types}
        self._cache: t.Optional[t.Dict[str, collab_config.CollaborationConfigBase]] = (
            None
        )

    @property
    def collab_dir(self) -> pathlib.Path:
        return self._dir / "collab_configs/"

    def path_for_collab_config(
        self, config: collab_config.CollaborationConfigBase
    ) -> pathlib.Path:
        return self.collab_dir / f"{config.name}.json"

    def get_collab_names_without_loading(self) -> t.List[str]:
        if self._cache is not None:
            return list(self._cache)
        return [str(p) for p in self.collab_dir.glob("*.json")]

    def get_all_collabs(self) -> t.List[collab_config.CollaborationConfigBase]:
        """Get all CollaborationConfigs, already resolved to the correct type."""
        if self._cache is None:
            ret = []
            for f in self.collab_dir.glob("*.json"):
                if not f.is_file():
                    logging.warning("Ignoring strange file in collab dir: %s", f)
                    continue
                with f.open() as fp:
                    try:
                        content = json.load(fp)
                    except json.JSONDecodeError:
                        logging.exception("Failed to parse collab config: %s", f)
                        continue
                    ctype = None
                    if isinstance(content, dict):
                        ctype = self._name_to_ctype.get(
                            content.get("api")  # type: ignore
                        )
                    if ctype is None:
                        logging.warning("Ignoring collab config of unknown type: %s", f)
                        continue
                try:
                    config = dataclass_json.dataclass_load_dict(content, ctype)
                    ret.append(config)
                except WrongTypeError:
                    logging.exception("Failed to parse collab config: %s", f)
            self._cache = {c.name: c for c in ret}
        return list(self._cache.values())

    def update_collab(self, collab: collab_config.CollaborationConfigBase) -> None:
        """Create or update a collaboration on disk without refreshing cached reads."""
        assert collab.api, "didn't set API?"
        path = self.path_for_collab_config(collab)
        dataclass_json.dataclass_dump_file(path, collab)

    def delete_collab(self, collab: collab_config.CollaborationConfigBase) -> None:
        """Delete a collaboration on disk without refreshing cached reads."""
        self.path_for_collab_config(collab).unlink(missing_ok=True)
