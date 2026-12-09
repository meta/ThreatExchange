# Copyright (c) Meta Platforms, Inc. and affiliates.

from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from threatexchange.cli.cli_config import CliState
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI


def test_cli_state_writes_and_deletes_at_overridden_collab_path(tmp_path: Path) -> None:
    class CustomPathState(CliState):
        def path_for_collab_config(self, config: CollaborationConfigBase) -> Path:
            return self.collab_dir / f"custom-{config.name}.json"

    state = CustomPathState([StaticSampleSignalExchangeAPI], tmp_path)
    collab = CollaborationConfigBase(
        "fixture", StaticSampleSignalExchangeAPI.get_name(), True
    )

    state.update_collab(collab)

    path = state.path_for_collab_config(collab)
    assert list(state.collab_dir.iterdir()) == [path]
    assert state.get_collab(collab.name) == collab

    state.delete_collab(collab)

    assert not path.exists()


@pytest.mark.parametrize("copy_state", [False, True])
def test_cli_state_resolves_collab_dir_when_used(
    tmp_path: Path, copy_state: bool
) -> None:
    class RedirectableState(CliState):
        redirect: Path | None = None

        @property
        def collab_dir(self) -> Path:
            return self.redirect or super().collab_dir

    original = RedirectableState([StaticSampleSignalExchangeAPI], tmp_path / "original")
    other = CliState([StaticSampleSignalExchangeAPI], tmp_path / "other")
    collab = CollaborationConfigBase(
        "fixture", StaticSampleSignalExchangeAPI.get_name(), True
    )
    original.update_collab(collab)
    original_path = original.path_for_collab_config(collab)
    redirected_collab = replace(collab, enabled=False)
    other.update_collab(redirected_collab)

    state = deepcopy(original) if copy_state else original
    state.redirect = other.collab_dir

    expected_path = other.collab_dir / "fixture.json"
    assert state.path_for_collab_config(collab) == expected_path
    assert state.get_collab_names_without_loading() == [str(expected_path)]
    assert state.get_all_collabs() == [redirected_collab]
    state.delete_collab(collab)
    assert not expected_path.exists()
    assert original_path.is_file()
