# Copyright (c) Meta Platforms, Inc. and affiliates.

from copy import deepcopy
import dbm
import json
from dataclasses import replace
from pathlib import Path
import typing as t
from unittest.mock import patch

import pytest

from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import (
    FetchCheckpointBase,
    FetchedSignalMetadata,
)
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import (
    BankConfig,
    BankContentConfig,
    IBankStore,
    PendingUpload,
    SignalTypeIndexBuildCheckpoint,
    UploadedSignal,
)


def test_collaborations_are_implicit_banks(tmp_path: Path) -> None:
    state = FileExchangeAndBankStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    banks: IBankStore = state
    api = StaticSampleSignalExchangeAPI.get_name()

    assert banks.get_banks() == {}
    state.exchange_update(CollaborationConfigBase("first", api=api), create=True)
    state.exchange_update(
        CollaborationConfigBase("second", api=api, enabled=False), create=True
    )
    assert set(banks.get_banks()) == {"first", "second"}
    assert banks.get_bank("first") == BankConfig("first", matching_enabled_ratio=1.0)

    state.exchange_delete("first")
    assert set(banks.get_banks()) == {"second"}


def _store(tmp_path: Path) -> FileExchangeAndBankStore:
    state = FileExchangeAndBankStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    return state


def _store_reopen(tmp_path: Path) -> FileExchangeAndBankStore:
    return FileExchangeAndBankStore([StaticSampleSignalExchangeAPI], tmp_path)


def test_bank_create_and_update(tmp_path: Path) -> None:
    state = _store(tmp_path)
    api = StaticSampleSignalExchangeAPI.get_name()
    state.exchange_update(CollaborationConfigBase("C", api=api), create=True)

    state.bank_update(BankConfig("C-CONFIRMED", 1.0), create=True)
    assert set(state.get_banks()) == {"C", "C-CONFIRMED"}
    # Empty banks persist
    assert set(_store_reopen(tmp_path).get_banks()) == {"C", "C-CONFIRMED"}

    for taken in ("C", "C-CONFIRMED"):
        with pytest.raises(ValueError, match="already exists"):
            state.bank_update(BankConfig(taken, 1.0), create=True)
    with pytest.raises(ValueError, match="already exists"):
        state.exchange_update(
            CollaborationConfigBase("C-CONFIRMED", api=api), create=True
        )
    with pytest.raises(ValueError, match="does not exist"):
        state.bank_update(BankConfig("MISSING", 1.0))
    with pytest.raises(NotImplementedError):
        state.bank_update(BankConfig("NEW", 1.0), rename_from="C-CONFIRMED")


def test_bank_ratio(tmp_path: Path) -> None:
    state = _store(tmp_path)
    api = StaticSampleSignalExchangeAPI.get_name()
    state.exchange_update(CollaborationConfigBase("C", api=api), create=True)
    state.bank_update(BankConfig("A", 0.25), create=True)
    a = state.bank_add_content("A", {VideoMD5Signal: "a"})
    state.bank_update(BankConfig("C", 0.0))

    expected = {"A": BankConfig("A", 0.25), "C": BankConfig("C", 0.0)}
    assert state.get_banks() == expected
    assert _store_reopen(tmp_path).get_banks() == expected
    assert not expected["C"].enabled
    (a_cfg,) = state.bank_content_get([a])
    assert a_cfg.bank == BankConfig("A", 0.25)

    state.bank_update(BankConfig("A", 1))
    assert state.get_bank("A") == BankConfig("A", 1.0)
    for bad in (-0.1, 1.5, float("nan"), True):
        with pytest.raises(ValueError, match="between 0.0 and 1.0"):
            state.bank_update(BankConfig("A", bad))
        with pytest.raises(ValueError, match="between 0.0 and 1.0"):
            state.bank_update(BankConfig("NEW", bad), create=True)
    assert set(state.get_banks()) == {"A", "C"}

    # A new bank or exchange with an old name doesn't keep its ratio
    state.bank_delete("A")
    state.bank_update(BankConfig("A", 1.0), create=True)
    state.exchange_delete("C")
    state.exchange_update(CollaborationConfigBase("C", api=api), create=True)
    assert state.get_banks() == {"A": BankConfig("A", 1.0), "C": BankConfig("C", 1.0)}


def test_bank_suppresses(tmp_path: Path) -> None:
    state = _store(tmp_path)
    # The banks to suppress don't need to exist
    ignore = BankConfig("A-IGNORE", 1.0, suppresses={"A", "A-CONFIRMED"})
    everything = BankConfig("ALL", 1.0, suppresses={BankConfig.ALL_BANKS})
    state.bank_update(ignore, create=True)
    state.bank_update(everything, create=True)
    state.bank_update(BankConfig("A", 1.0), create=True)
    content_id = state.bank_add_content("A-IGNORE", {VideoMD5Signal: "a"})

    expected = {
        "A-IGNORE": ignore,
        "ALL": everything,
        "A": BankConfig("A", 1.0, suppresses=set()),
    }
    for store in (state, _store_reopen(tmp_path)):
        assert store.get_banks() == expected
        (content,) = store.bank_content_get([content_id])
        assert content.bank == ignore

    state.bank_update(replace(ignore, suppresses=set()))
    assert state.get_bank("A-IGNORE") == BankConfig("A-IGNORE", 1.0)

    # A new bank with an old name doesn't keep what it suppressed
    state.bank_delete("ALL")
    state.bank_update(BankConfig("ALL", 1.0), create=True)
    assert state.get_bank("ALL") == BankConfig("ALL", 1.0)


def test_bank_configs_stored_before_suppresses(tmp_path: Path) -> None:
    state = _store(tmp_path)
    state.bank_update(BankConfig("A-IGNORE", 1.0), create=True)
    with dbm.open(str(state.bank_content_db_path), "w") as db:
        db["_banks"] = json.dumps(
            {"A-IGNORE": {"matching_enabled_ratio": 0.5, "deleted": False}}
        )
    assert state.get_banks() == {"A-IGNORE": BankConfig("A-IGNORE", 0.5)}


def test_all_banks_name_is_reserved(tmp_path: Path) -> None:
    state = _store(tmp_path)
    api = StaticSampleSignalExchangeAPI.get_name()
    with pytest.raises(ValueError, match="reserved"):
        state.bank_update(BankConfig("*", 1.0), create=True)
    with pytest.raises(ValueError, match="reserved"):
        state.exchange_update(CollaborationConfigBase("*", api=api), create=True)
    assert state.get_banks() == {}


def test_bank_ratio_of_exchange_bank_not_stored_yet(tmp_path: Path) -> None:
    state = _store(tmp_path)
    api = StaticSampleSignalExchangeAPI.get_name()
    # As if creating the exchange was interrupted before its bank was stored
    state.update_collab(CollaborationConfigBase("C", api=api))
    assert state.get_banks() == {"C": BankConfig("C", 1.0)}

    state.bank_update(BankConfig("C", 0.5))
    assert state.get_banks() == {"C": BankConfig("C", 0.5)}


def test_bank_configs_stored_before_ratios(tmp_path: Path) -> None:
    state = _store(tmp_path)
    state.bank_update(BankConfig("A", 1.0), create=True)
    a = state.bank_add_content("A", {VideoMD5Signal: "a"})
    # Before ratios, each bank stored only an int
    with dbm.open(str(state.bank_content_db_path), "w") as db:
        db["_banks"] = json.dumps({"A": a, "OLD": a + 1})

    assert state.get_banks() == {
        "A": BankConfig("A", 1.0),
        "OLD": BankConfig("OLD", 1.0),
    }
    assert [c.id for c in state.bank_content_get([a])] == [a]
    state.bank_update(BankConfig("A", 0.5))
    assert state.get_bank("A") == BankConfig("A", 0.5)
    assert [c.id for c in state.bank_content_get([a])] == [a]


def test_bank_content_lifecycle(tmp_path: Path) -> None:
    state = _store(tmp_path)
    for name in ("A", "B"):
        state.bank_update(BankConfig(name, 1.0), create=True)

    a1 = state.bank_add_content("A", {VideoMD5Signal: "a1"})
    b1 = state.bank_add_content(
        "B",
        {VideoMD5Signal: "b1", RawTextSignal: "text"},
        BankContentConfig(
            id=0,
            disable_until_ts=BankContentConfig.DISABLED,
            collab_metadata={"C": ["k"]},
            original_media_uri="file:///x",
            bank=BankConfig("ignored", 1.0),
        ),
    )
    state = _store_reopen(tmp_path)
    a2 = state.bank_add_content("A", {VideoMD5Signal: "a2"})
    assert (a1, b1, a2) == (1, 2, 3)

    assert state.bank_content_get_signals([b1, a2, 99]) == {
        b1: {"video_md5": "b1", "raw_text": "text"},
        a2: {"video_md5": "a2"},
    }
    a1_cfg, b1_cfg = state.bank_content_get([a1, b1, 99])
    assert a1_cfg == BankContentConfig(
        id=a1,
        disable_until_ts=BankContentConfig.ENABLED,
        collab_metadata={},
        original_media_uri=None,
        bank=BankConfig("A", 1.0),
    )
    assert not b1_cfg.enabled
    assert b1_cfg.collab_metadata == {"C": ["k"]}
    assert b1_cfg.original_media_uri == "file:///x"
    assert b1_cfg.bank == BankConfig("B", 1.0)

    # Disabling
    state.bank_content_update(
        replace(a1_cfg, disable_until_ts=BankContentConfig.DISABLED)
    )
    (a1_cfg,) = state.bank_content_get([a1])
    assert not a1_cfg.enabled
    assert state.bank_content_get_signals([a1]) == {a1: {"video_md5": "a1"}}
    with pytest.raises(ValueError, match="can't be moved"):
        state.bank_content_update(replace(a1_cfg, bank=BankConfig("B", 1.0)))
    with pytest.raises(KeyError):
        state.bank_content_update(replace(a1_cfg, id=99))

    # Removal
    assert state.bank_remove_content("B", a1) == 0
    assert state.bank_remove_content("A", a1) == 1
    assert state.bank_remove_content("A", a1) == 0
    assert state.bank_content_get([a1]) == []

    # Removed ids are not reused
    assert state.bank_add_content("A", {VideoMD5Signal: "a3"}) == 4


def test_bank_add_content_requires_stored_bank(tmp_path: Path) -> None:
    state = _store(tmp_path)
    api = StaticSampleSignalExchangeAPI.get_name()
    state.exchange_update(CollaborationConfigBase("C", api=api), create=True)
    for name in ("C", "MISSING"):
        with pytest.raises(KeyError):
            state.bank_add_content(name, {VideoMD5Signal: "x"})


def test_bank_delete(tmp_path: Path) -> None:
    state = _store(tmp_path)
    api = StaticSampleSignalExchangeAPI.get_name()
    state.exchange_update(CollaborationConfigBase("C", api=api), create=True)
    for name in ("A", "B"):
        state.bank_update(BankConfig(name, 1.0), create=True)
    a = state.bank_add_content("A", {VideoMD5Signal: "a"})
    b = state.bank_add_content("B", {VideoMD5Signal: "b"})

    state.bank_delete("A")
    state.bank_delete("A")
    with pytest.raises(ValueError, match="fetched for the collaboration"):
        state.bank_delete("C")  # Only deleting the exchange deletes its bank
    assert set(state.get_banks()) == {"B", "C"}
    assert set(state.bank_content_get_signals([a, b])) == {b}

    # Recreating the bank doesn't bring back its old content
    state.bank_update(BankConfig("A", 1.0), create=True)
    assert state.bank_content_get([a]) == []


def _interrupted_delete(state: FileExchangeAndBankStore, name: str) -> None:
    """Delete a bank, interrupted after it's marked deleted"""
    with patch.object(
        FileExchangeAndBankStore,
        "_db_finish_delete",
        side_effect=KeyboardInterrupt,
    ):
        with pytest.raises(KeyboardInterrupt):
            state.bank_delete(name)


def _stored_ids(state: FileExchangeAndBankStore) -> t.Set[int]:
    with dbm.open(str(state.bank_content_db_path), "r") as db:
        keys: t.List[bytes] = list(t.cast(t.Any, db).keys())
        return {int(k) for k in keys if not k.startswith(b"_")}


def test_interrupted_bank_delete(tmp_path: Path) -> None:
    state = _store(tmp_path)
    state.bank_update(BankConfig("A", 0.5), create=True)
    a = state.bank_add_content("A", {VideoMD5Signal: "a"})
    _interrupted_delete(state, "A")

    # The bank is gone, and its remaining content is ignored
    assert a in _stored_ids(state)
    assert state.get_banks() == {}
    assert state.bank_content_get([a]) == []
    assert state.bank_content_get_signals([a]) == {}
    assert list(state.bank_yield_content()) == []
    assert state.bank_remove_content("A", a) == 0
    with pytest.raises(KeyError):
        state.bank_add_content("A", {VideoMD5Signal: "b"})
    with pytest.raises(ValueError, match="does not exist"):
        state.bank_update(BankConfig("A", 1.0))

    # Deleting it again finishes the delete
    state.bank_delete("A")
    assert _stored_ids(state) == set()
    with dbm.open(str(state.bank_content_db_path), "r") as db:
        assert json.loads(db["_banks"]) == {}


def test_create_finishes_interrupted_bank_delete(tmp_path: Path) -> None:
    state = _store(tmp_path)
    state.bank_update(BankConfig("A", 0.5), create=True)
    a = state.bank_add_content("A", {VideoMD5Signal: "a"})
    state.bank_update(BankConfig("B", 1.0), create=True)
    b = state.bank_add_content("B", {VideoMD5Signal: "b"})
    _interrupted_delete(state, "A")

    state.bank_update(BankConfig("A", 1.0), create=True)
    assert _stored_ids(state) == {b}
    assert state.get_banks() == {"A": BankConfig("A", 1.0), "B": BankConfig("B", 1.0)}
    a2 = state.bank_add_content("A", {VideoMD5Signal: "a2"})
    assert a2 > a
    assert [c.id for c in state.bank_content_get([a, a2])] == [a2]


def test_store_writes_and_deletes_at_overridden_collab_path(tmp_path: Path) -> None:
    class CustomPathStore(FileExchangeAndBankStore):
        def path_for_collab_config(self, config: CollaborationConfigBase) -> Path:
            return self.collab_dir / f"custom-{config.name}.json"

    state = CustomPathStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    collab = CollaborationConfigBase(
        "fixture", api=StaticSampleSignalExchangeAPI.get_name()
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
    state = FileExchangeAndBankStore([StaticSampleSignalExchangeAPI], tmp_path)
    state.collab_dir.mkdir()
    collab = CollaborationConfigBase(
        "fixture", api=StaticSampleSignalExchangeAPI.get_name()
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
    class RedirectableStore(FileExchangeAndBankStore):
        redirect: Path | None = None

        @property
        def collab_dir(self) -> Path:
            return self.redirect or super().collab_dir

    original = RedirectableStore([StaticSampleSignalExchangeAPI], tmp_path / "original")
    other = FileExchangeAndBankStore(
        [StaticSampleSignalExchangeAPI], tmp_path / "other"
    )
    original.collab_dir.mkdir(parents=True)
    other.collab_dir.mkdir(parents=True)
    collab = CollaborationConfigBase(
        "fixture", api=StaticSampleSignalExchangeAPI.get_name()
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


def test_bank_yield_content(tmp_path: Path) -> None:
    state = _store(tmp_path)
    for name in ("A", "B"):
        state.bank_update(BankConfig(name, 1.0), create=True)
    a = state.bank_add_content("A", {VideoMD5Signal: "a", RawTextSignal: "text"})
    b = state.bank_add_content("B", {VideoMD5Signal: "b"})
    c = state.bank_add_content("A", {RawTextSignal: "c"})
    state.bank_content_update(
        replace(state.bank_content_get([c])[0], disable_until_ts=0)
    )
    gone = state.bank_add_content("B", {VideoMD5Signal: "gone"})
    state.bank_remove_content("B", gone)

    def items(**kwargs) -> list:
        return [
            (i.bank_content_id, i.signal_type_name, i.signal_val)
            for i in state.bank_yield_content(**kwargs)
        ]

    everything = [
        (a, "video_md5", "a"),
        (a, "raw_text", "text"),
        (b, "video_md5", "b"),
        (c, "raw_text", "c"),  # Disabled content is included
    ]
    assert items() == everything
    assert items(batch_size=1) == everything
    assert items(signal_type=VideoMD5Signal) == [everything[0], everything[2]]

    def upto(content_id: int) -> SignalTypeIndexBuildCheckpoint:
        return SignalTypeIndexBuildCheckpoint(-1, content_id, -1)

    target = state.get_current_index_build_target(VideoMD5Signal)
    assert target == upto(gone)
    assert items(after=None, until=target) == everything
    assert items(after=SignalTypeIndexBuildCheckpoint.get_empty()) == everything
    assert items(after=upto(a)) == everything[2:]
    assert items(after=upto(a), until=upto(b)) == [everything[2]]
    assert items(after=upto(b), signal_type=VideoMD5Signal) == []
    assert items(until=upto(a)) == everything[:2]

    # Can be written to while iterating
    for item in state.bank_yield_content(batch_size=1):
        state.bank_add_content("A", {VideoMD5Signal: item.signal_val})
    state.bank_delete("B")
    assert [i for i, *_ in items()] == [a, a, c, 5, 6, 7, 8]


def _upload_store(tmp_path: Path) -> FileExchangeAndBankStore:
    """A store that knows signal types, with exchange X and its confirmed bank"""
    state = FileExchangeAndBankStore(
        [StaticSampleSignalExchangeAPI],
        tmp_path,
        signal_types=[RawTextSignal, VideoMD5Signal],
    )
    state.collab_dir.mkdir(exist_ok=True)
    if state.exchange_get("X") is None:
        api = StaticSampleSignalExchangeAPI.get_name()
        state.exchange_update(CollaborationConfigBase("X", api=api), create=True)
        state.bank_update(BankConfig("X-CONFIRMED", 1.0), create=True)
    return state


def test_uploads_pending_until_each_type_is_marked(tmp_path: Path) -> None:
    state = _upload_store(tmp_path)
    a = state.bank_add_content(
        "X-CONFIRMED", {RawTextSignal: "a", VideoMD5Signal: "a5"}
    )
    b = state.bank_add_content("X-CONFIRMED", {RawTextSignal: "b"})
    a_text = PendingUpload("X", a, RawTextSignal, "a")
    a_md5 = PendingUpload("X", a, VideoMD5Signal, "a5")
    b_text = PendingUpload("X", b, RawTextSignal, "b")
    assert state.bank_get_uploads("X") == ([a_text, a_md5, b_text], {})

    with_id = UploadedSignal(123, "remote")
    state.bank_mark_uploaded(a_text, with_id)
    # Other updates of the content keep it
    (cfg,) = state.bank_content_get([a])
    state.bank_content_update(replace(cfg, original_media_uri="uri"))
    state = _upload_store(tmp_path)
    marked = {("raw_text", "a"): with_id}
    assert state.bank_get_uploads("X") == ([a_md5, b_text], marked)
    # What's already uploaded isn't limited to the content ids
    assert state.bank_get_uploads("X", [b]) == ([b_text], marked)
    assert state.bank_get_uploads("X", []) == ([], marked)

    without_id = UploadedSignal(456)
    state.bank_mark_uploaded(a_md5, without_id)
    marked["video_md5", "a5"] = without_id
    assert state.bank_get_uploads("X") == ([b_text], marked)

    # Marking missing content does nothing
    state.bank_remove_content("X-CONFIRMED", b)
    state.bank_mark_uploaded(b_text, with_id)
    assert state.bank_get_uploads("X") == ([], marked)
    assert state.bank_content_get([b]) == []


def test_uploads_only_come_from_the_confirmed_bank(tmp_path: Path) -> None:
    state = _upload_store(tmp_path)
    api = StaticSampleSignalExchangeAPI.get_name()
    state.exchange_update(CollaborationConfigBase("Y", api=api), create=True)
    for bank in ("X-IGNORE", "Y-CONFIRMED", "OTHER"):
        state.bank_update(BankConfig(bank, 1.0), create=True)
        state.bank_add_content(bank, {RawTextSignal: bank})
    collab = state.exchange_get("X")
    assert collab is not None
    state.exchange_commit_fetch(
        collab,
        None,
        {("raw_text", "fetched"): FetchedSignalMetadata()},
        FetchCheckpointBase(),
    )
    assert "fetched" in {i.signal_val for i in state.bank_yield_content()}
    assert state.bank_get_uploads("X") == ([], {})
    (pending,), _ = state.bank_get_uploads("Y")
    assert pending.signal == "Y-CONFIRMED"


def test_uploads_skip_unknown_signal_types(tmp_path: Path) -> None:
    state = _upload_store(tmp_path)
    content_id = state.bank_add_content(
        "X-CONFIRMED", {URLSignal: "url", RawTextSignal: "a"}
    )
    assert state.bank_get_uploads("X") == (
        [PendingUpload("X", content_id, RawTextSignal, "a")],
        {},
    )


def test_uploads_skip_deleted_banks_and_exchanges(tmp_path: Path) -> None:
    state = _upload_store(tmp_path)
    uploaded = state.bank_add_content("X-CONFIRMED", {RawTextSignal: "a"})
    state.bank_mark_uploaded(
        PendingUpload("X", uploaded, RawTextSignal, "a"), UploadedSignal(1)
    )
    state.bank_add_content("X-CONFIRMED", {RawTextSignal: "b"})
    _interrupted_delete(state, "X-CONFIRMED")
    assert state.bank_get_uploads("X") == ([], {})

    state.exchange_delete("X")
    assert state.bank_get_uploads("X") == ([], {})
    # A new exchange with the same name starts clean
    assert _upload_store(tmp_path).bank_get_uploads("X") == ([], {})


def test_bank_content_stored_before_uploads(tmp_path: Path) -> None:
    state = _upload_store(tmp_path)
    content_id = state.bank_add_content("X-CONFIRMED", {RawTextSignal: "a"})
    with dbm.open(str(state.bank_content_db_path), "w") as db:
        stored = json.loads(db[str(content_id)])
        del stored["uploaded"]
        db[str(content_id)] = json.dumps(stored)
    item = PendingUpload("X", content_id, RawTextSignal, "a")
    assert state.bank_get_uploads("X") == ([item], {})
    state.bank_mark_uploaded(item, UploadedSignal(1, "id"))
    assert state.bank_get_uploads("X") == (
        [],
        {("raw_text", "a"): UploadedSignal(1, "id")},
    )
