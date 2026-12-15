# Copyright (c) Meta Platforms, Inc. and affiliates.

from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from threatexchange.cli.storage.file_collaboration_config_store import (
    FileCollaborationConfigStore,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import NoCheckpointing
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.storage.interfaces import BankConfig, IBankStore


def test_collaborations_are_implicit_banks(tmp_path: Path) -> None:
    state = FileCollaborationConfigStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    banks: IBankStore = state
    api = StaticSampleSignalExchangeAPI.get_name()

    assert banks.get_banks() == {}
    state.exchange_update(CollaborationConfigBase("first", api, True), create=True)
    state.exchange_update(CollaborationConfigBase("second", api, False), create=True)
    assert set(banks.get_banks()) == {"first", "second"}
    assert banks.get_bank("first") == BankConfig("first", matching_enabled_ratio=1.0)

    state.exchange_delete("first")
    assert set(banks.get_banks()) == {"second"}


def test_cli_bank_creation_and_fetch_commit_are_unsupported(tmp_path: Path) -> None:
    state = FileCollaborationConfigStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    with pytest.raises(NotImplementedError):
        state.bank_update(
            BankConfig("fixture", matching_enabled_ratio=1.0), create=True
        )
    assert state.get_banks() == {}

    api = StaticSampleSignalExchangeAPI.get_name()
    collab = CollaborationConfigBase("fixture", api, True)
    state.exchange_update(collab, create=True)
    with pytest.raises(NotImplementedError):
        state.exchange_commit_fetch(collab, None, {}, NoCheckpointing())


def test_store_writes_and_deletes_at_overridden_collab_path(tmp_path: Path) -> None:
    class CustomPathStore(FileCollaborationConfigStore):
        def path_for_collab_config(self, config: CollaborationConfigBase) -> Path:
            return self.collab_dir / f"custom-{config.name}.json"

    state = CustomPathStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    collab = CollaborationConfigBase(
        "fixture", StaticSampleSignalExchangeAPI.get_name(), True
    )

    state.exchange_update(collab, create=True)

    path = state.path_for_collab_config(collab)
    assert list(state.collab_dir.iterdir()) == [path]
    assert state.exchange_get(collab.name) == collab
    with pytest.raises(ValueError, match="already exists"):
        state.exchange_update(collab, create=True)

    updated = replace(collab, enabled=False)
    state.exchange_update(updated)
    reloaded = CustomPathStore([StaticSampleSignalExchangeAPI], tmp_path)
    assert reloaded.exchanges_get() == {collab.name: updated}

    state.exchange_delete(collab.name)
    assert state.exchange_get(collab.name) is None
    assert not path.exists()
    state.exchange_delete(collab.name)
    with pytest.raises(ValueError, match="does not exist"):
        state.exchange_update(collab)


def test_legacy_and_new_methods_share_collab_cache(tmp_path: Path) -> None:
    state = FileCollaborationConfigStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    collab = CollaborationConfigBase(
        "fixture", StaticSampleSignalExchangeAPI.get_name(), True
    )
    assert state.exchange_get(collab.name) is None
    state.update_collab(collab)
    with pytest.raises(ValueError, match="already exists"):
        state.exchange_update(replace(collab, enabled=False), create=True)
    assert state.exchange_get(collab.name) == collab

    state.delete_collab(collab)
    assert state.exchange_get(collab.name) is None


@pytest.mark.parametrize("copy_state", [False, True])
def test_store_resolves_collab_dir_when_used(tmp_path: Path, copy_state: bool) -> None:
    class RedirectableStore(FileCollaborationConfigStore):
        redirect: Path | None = None

        @property
        def collab_dir(self) -> Path:
            return self.redirect or super().collab_dir

    original = RedirectableStore([StaticSampleSignalExchangeAPI], tmp_path / "original")
    other = FileCollaborationConfigStore(
        [StaticSampleSignalExchangeAPI], tmp_path / "other"
    )
    original.collab_dir.mkdir(parents=True)
    other.collab_dir.mkdir(parents=True)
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
    assert state.exchanges_get() == {"fixture": redirected_collab}
    state.delete_collab(collab)
    assert not expected_path.exists()
    assert original_path.is_file()
