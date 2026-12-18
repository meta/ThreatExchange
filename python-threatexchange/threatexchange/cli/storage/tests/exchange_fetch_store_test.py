# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Tests for fetching into FileCollaborationConfigStore: records, fetch status,
and the bank content each exchange gets from its records.
"""

from dataclasses import replace
import json
import pathlib
import time
import typing as t
from unittest.mock import patch

import pytest

from threatexchange.cli.storage import file_collaboration_config_store as fccs
from threatexchange.cli.storage.file_collaboration_config_store import (
    FileCollaborationConfigStore,
    RecordLocalState,
    record_key_from_str,
    record_key_to_str,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.clients.stopncii.api import (
    StopNCIICSPFeedback,
    StopNCIICSPFeedbackValue,
)
from threatexchange.exchanges.fetch_state import (
    FetchedSignalMetadata,
    SignalOpinionCategory,
)
from threatexchange.exchanges.impl.fb_threatexchange_api import (
    FBThreatExchangeIndicatorRecord,
    FBThreatExchangeOpinion,
)
from threatexchange.exchanges.impl.ncmec_api import NCMECSignalMetadata
from threatexchange.exchanges.impl.stop_ncii_api import StopNCIISignalMetadata
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.exchanges.tests.fake_exchange import (
    FakeCheckpoint,
    FakeIdKeyedAPI,
    FakeIdRecord,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.storage import interfaces as iface

PDQ_A = "a" * 64
PDQ_B = "b" * 64
MD5_A = "a" * 32
CP1 = FakeCheckpoint(100)
CP2 = FakeCheckpoint(200)


class _TagUnionAPI(FakeIdKeyedAPI):
    """Merging unions tags with the stored record, so merge is observable."""

    @classmethod
    def get_name(cls) -> str:
        return "tag_union"

    @classmethod
    def fetch_value_merge(
        cls, old: t.Optional[FakeIdRecord], new: t.Optional[FakeIdRecord]
    ) -> t.Optional[FakeIdRecord]:
        merged = super().fetch_value_merge(old, new)
        if merged is not None and old is not None:
            merged = replace(merged, tags=sorted(set(old.tags) | set(merged.tags)))
        return merged


def _store(tmp_path: pathlib.Path) -> FileCollaborationConfigStore:
    store = FileCollaborationConfigStore(
        [StaticSampleSignalExchangeAPI, FakeIdKeyedAPI, _TagUnionAPI],
        tmp_path,
        signal_types=[PdqSignal, VideoMD5Signal],
    )
    store.collab_dir.mkdir(exist_ok=True)
    return store


def _exchange(
    store: FileCollaborationConfigStore,
    api: t.Type[FakeIdKeyedAPI] = FakeIdKeyedAPI,
    name: str = "EX",
) -> CollaborationConfigBase:
    collab = api.make_collab(name)
    store.exchange_update(collab, create=True)
    return collab


def _bank_content(
    store: FileCollaborationConfigStore, bank: str
) -> t.Dict[int, t.Tuple[iface.BankContentConfig, t.Dict[str, str]]]:
    """All content in a bank: id -> (config, signals)"""
    ids = {item.bank_content_id for item in store.bank_yield_content()}
    signals = store.bank_content_get_signals(ids)
    return {
        c.id: (c, signals[c.id])
        for c in store.bank_content_get(ids)
        if c.bank.name == bank
    }


def _signals(store: FileCollaborationConfigStore, bank: str) -> t.List[t.Dict]:
    return sorted(
        (s for _, s in _bank_content(store, bank).values()), key=lambda s: str(s)
    )


def _created_ts(store: FileCollaborationConfigStore) -> t.Dict[int, int]:
    return {
        i.bank_content_id: i.bank_content_timestamp for i in store.bank_yield_content()
    }


def test_record_key_roundtrip() -> None:
    for key in ["abc", 123, ("pdq", "abc"), ("a", ("b", 1))]:
        as_str = record_key_to_str(key)
        assert isinstance(as_str, str)
        assert record_key_from_str(as_str) == key


@pytest.mark.parametrize(
    "value",
    [
        FetchedSignalMetadata(),
        # int dict keys, which JSON turns into str
        NCMECSignalMetadata({1: {"a", "b"}, 2: set()}),
        StopNCIISignalMetadata(
            [StopNCIICSPFeedback(StopNCIICSPFeedbackValue.Blocked, {"t"}, "csp")]
        ),
        FBThreatExchangeIndicatorRecord(
            [
                FBThreatExchangeOpinion(
                    False, SignalOpinionCategory.POSITIVE_CLASS, {"t"}, 1, 2
                ),
                FBThreatExchangeOpinion(
                    True, SignalOpinionCategory.NEGATIVE_CLASS, set(), 3, None
                ),
            ]
        ),
        FakeIdRecord(owner=1, tags=["a", "b"], md5=MD5_A, pdq=PDQ_A),
    ],
    ids=lambda v: type(v).__name__,
)
def test_record_json_roundtrip(value: FetchedSignalMetadata) -> None:
    """Every API's record class must load back from JSON unchanged"""
    record = fccs._ExchangeDataRecord(value, 3, RecordLocalState(opinion="x"))
    raw = fccs._dump_record(record)
    assert fccs._load_record(raw, type(value)) == record
    # Stored as JSON, not pickle
    json.loads(raw)


def test_exchange_create_makes_bank(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    _exchange(store)
    assert store.get_bank("EX") == iface.BankConfig("EX", 1.0)
    assert set(store._stored_bank_names()) == {"EX"}

    status = store.exchange_get_fetch_status("EX")
    assert status == iface.FetchStatus.get_default()
    assert store.exchange_get_fetch_checkpoint("EX") is None


def test_fetch_status_lifecycle(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)

    store.exchange_start_fetch("EX")
    assert store.exchange_get_fetch_status("EX").fetch_in_progress
    store.exchange_commit_fetch(collab, None, {1: FakeIdRecord(pdq=PDQ_A)}, CP1)
    assert store.exchange_get_fetch_checkpoint("EX") == CP1
    store.exchange_complete_fetch("EX", is_up_to_date=False, exception=True)

    status = _store(tmp_path).exchange_get_fetch_status("EX")
    assert not status.fetch_in_progress
    assert status.last_fetch_succeeded is False
    assert not status.up_to_date
    assert status.checkpoint_ts is not None  # FakeCheckpoint has no timestamp
    assert status.fetched_items == 1
    assert status.last_fetch_complete_ts is not None


def test_commit_fetch_populates_bank(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = CollaborationConfigBase(
        "EX", StaticSampleSignalExchangeAPI.get_name(), True
    )
    store.exchange_update(collab, create=True)
    cp = FakeCheckpoint()

    dat: dict = {
        ("pdq", PDQ_A): FetchedSignalMetadata(),
        ("video_md5", MD5_A): FetchedSignalMetadata(),
        ("pdq", "not a valid pdq"): FetchedSignalMetadata(),
    }
    store.exchange_commit_fetch(collab, None, dat, cp)

    # All records are stored, even the one without usable signals
    assert store.exchange_get_fetch_status("EX").fetched_items == 3
    content = _bank_content(store, "EX")
    assert _signals(store, "EX") == [{"pdq": PDQ_A}, {"video_md5": MD5_A}]
    for cfg, signals in content.values():
        assert cfg.enabled
        # collab_metadata points back at the fetched record
        [(collab_name, [key_str])] = cfg.collab_metadata.items()
        assert collab_name == "EX"
        key = record_key_from_str(key_str)
        assert key == next(iter(signals.items()))
        assert store.exchange_get_data("EX", key) == FetchedSignalMetadata()

    # Committing the same data again doesn't create duplicates
    store.exchange_commit_fetch(collab, cp, dat, cp)
    assert _bank_content(store, "EX").keys() == content.keys()

    # Deleting a record removes its content
    store.exchange_commit_fetch(collab, cp, {("pdq", PDQ_A): None}, cp)
    assert _signals(store, "EX") == [{"video_md5": MD5_A}]
    with pytest.raises(KeyError):
        store.exchange_get_data("EX", ("pdq", PDQ_A))


def test_commit_fetch_applies_merge(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store, _TagUnionAPI)

    store.exchange_commit_fetch(
        collab, None, {1: FakeIdRecord(pdq=PDQ_A, tags=["x"])}, CP1
    )
    store.exchange_commit_fetch(
        collab, CP1, {1: FakeIdRecord(pdq=PDQ_A, tags=["y"])}, CP2
    )
    # Merged with the stored value, rather than replaced
    assert store.exchange_get_data("EX", 1) == FakeIdRecord(pdq=PDQ_A, tags=["x", "y"])

    # Merge returning None deletes the record and its content
    store.exchange_commit_fetch(collab, CP2, {1: FakeIdRecord(deleted=True)}, CP2)
    with pytest.raises(KeyError):
        store.exchange_get_data("EX", 1)
    assert _bank_content(store, "EX") == {}
    assert store.exchange_get_fetch_status("EX").fetched_items == 0


def test_commit_fetch_signal_changes(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)

    store.exchange_commit_fetch(collab, None, {1: FakeIdRecord(pdq=PDQ_A)}, CP1)
    [content_id] = _bank_content(store, "EX")
    created_before = _created_ts(store)[content_id]

    # Signal changes: same content id, new signal, newer timestamp
    with patch("time.time", return_value=time.time() + 10):
        store.exchange_commit_fetch(collab, CP1, {1: FakeIdRecord(pdq=PDQ_B)}, CP1)
    assert store.bank_content_get_signals([content_id]) == {content_id: {"pdq": PDQ_B}}
    assert _created_ts(store)[content_id] > created_before

    # No more usable signals: content removed, record kept
    store.exchange_commit_fetch(collab, CP1, {1: FakeIdRecord(tags=["z"])}, CP1)
    assert _bank_content(store, "EX") == {}
    assert store.exchange_get_data("EX", 1) == FakeIdRecord(tags=["z"])

    # Signal comes back: new content
    store.exchange_commit_fetch(collab, CP1, {1: FakeIdRecord(pdq=PDQ_A)}, CP1)
    [new_content_id] = _bank_content(store, "EX")
    assert new_content_id != content_id


def test_commit_keeps_disabled_content_disabled(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)
    store.exchange_commit_fetch(collab, None, {1: FakeIdRecord(pdq=PDQ_A)}, CP1)
    [(cfg, _)] = _bank_content(store, "EX").values()

    # Exchange content can be disabled, but not added or removed directly
    store.bank_content_update(replace(cfg, disable_until_ts=0))
    with pytest.raises(KeyError, match="fetched for the collaboration"):
        store.bank_add_content("EX", {PdqSignal: PDQ_B})
    with pytest.raises(ValueError, match="fetched for the collaboration"):
        store.bank_remove_content("EX", cfg.id)
    with pytest.raises(ValueError, match="fetched for the collaboration"):
        store.bank_delete("EX")

    store.exchange_commit_fetch(collab, CP1, {1: FakeIdRecord(pdq=PDQ_B)}, CP1)
    [(cfg, signals)] = _bank_content(store, "EX").values()
    assert signals == {"pdq": PDQ_B}
    assert not cfg.enabled


def _record_local(
    store: FileCollaborationConfigStore, name: str, key: t.Any
) -> RecordLocalState:
    with store._open_exchange_data(name) as db:
        return fccs._load_record(
            db[record_key_to_str(key).encode()], FakeIdRecord
        ).local


def _set_record_local(
    store: FileCollaborationConfigStore, name: str, key: t.Any, **kwargs: t.Any
) -> None:
    db_key = record_key_to_str(key).encode()
    with store._open_exchange_data(name) as db:
        record = fccs._load_record(db[db_key], FakeIdRecord)
        record.local = replace(record.local, **kwargs)
        db[db_key] = fccs._dump_record(record)


def _fetch(
    store: FileCollaborationConfigStore,
    collab: CollaborationConfigBase,
    *batches: t.Dict[int, t.Optional[FakeIdRecord]],
    up_to_date: bool = True,
) -> None:
    store.exchange_start_fetch(collab.name)
    checkpoint = store.exchange_get_fetch_checkpoint(collab.name)
    for i, batch in enumerate(batches):
        cp = FakeCheckpoint((i + 1) * 100)
        store.exchange_commit_fetch(collab, checkpoint, batch, cp)
        checkpoint = cp
    store.exchange_complete_fetch(
        collab.name, is_up_to_date=up_to_date, exception=False
    )


def test_full_refetch_deletes_unseen_records(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)
    _fetch(
        store,
        collab,
        {1: FakeIdRecord(pdq=PDQ_A), 2: FakeIdRecord(pdq=PDQ_B)},
        {3: FakeIdRecord(md5=MD5_A)},
    )
    assert store.exchange_get_fetch_status("EX").fetched_items == 3
    _set_record_local(store, "EX", 1, opinion="FALSE_POSITIVE")

    # An incremental fetch doesn't delete what it didn't see
    _fetch(store, collab, {2: FakeIdRecord(pdq=PDQ_B)})
    assert store.exchange_get_fetch_status("EX").fetched_items == 3

    # A full refetch does, once it's up to date
    store.exchange_request_full_refetch("EX")
    assert store.exchange_get_fetch_checkpoint("EX") is None
    assert store.exchange_get_fetch_status("EX").fetched_items == 3
    _fetch(store, collab, {1: FakeIdRecord(pdq=PDQ_A)})
    assert store.exchange_get_fetch_status("EX").fetched_items == 1
    assert _signals(store, "EX") == [{"pdq": PDQ_A}]
    # Seen records keep their local state
    assert _record_local(store, "EX", 1).opinion == "FALSE_POSITIVE"


def test_interrupted_full_refetch_resumes(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)
    _fetch(store, collab, {1: FakeIdRecord(pdq=PDQ_A), 2: FakeIdRecord(pdq=PDQ_B)})

    store.exchange_request_full_refetch("EX")
    # Not up to date (e.g. hit --limit), or failed: nothing deleted yet
    _fetch(store, collab, {1: FakeIdRecord(pdq=PDQ_A)}, up_to_date=False)
    store.exchange_start_fetch("EX")
    store.exchange_complete_fetch("EX", is_up_to_date=True, exception=True)
    assert store.exchange_get_fetch_status("EX").fetched_items == 2

    # Resuming from the checkpoint continues the same full refetch
    assert store.exchange_get_fetch_checkpoint("EX") == CP1
    _fetch(store, collab, {})
    assert store.exchange_get_fetch_status("EX").fetched_items == 1
    assert _signals(store, "EX") == [{"pdq": PDQ_A}]

    # Once done, it's no longer a full refetch
    _fetch(store, collab, {})
    assert store.exchange_get_fetch_status("EX").fetched_items == 1


def test_exchange_delete_tears_down(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)
    other = _exchange(store, name="OTHER")
    for c in (collab, other):
        _fetch(store, c, {1: FakeIdRecord(pdq=PDQ_A)})

    store.exchange_delete("EX")
    assert set(store.get_banks()) == {"OTHER"}
    assert _bank_content(store, "EX") == {}
    assert len(_bank_content(store, "OTHER")) == 1

    # Recreating starts from empty
    store.exchange_update(collab, create=True)
    assert _bank_content(store, "EX") == {}
    assert store.exchange_get_fetch_status("EX") == iface.FetchStatus.get_default()
    assert store.exchange_get_fetch_checkpoint("EX") is None


def test_exchange_delete_order(tmp_path: pathlib.Path) -> None:
    """Teardown is status, records, bank, config: interrupting leaves the later ones"""
    store = _store(tmp_path)
    collab = _exchange(store)

    _fetch(store, collab, {1: FakeIdRecord(pdq=PDQ_A)})
    with patch.object(fccs, "delete_dbm", side_effect=OSError("boom")):
        with pytest.raises(OSError):
            store.exchange_delete("EX")
    assert store.exchange_get_fetch_checkpoint("EX") is None
    assert store.exchange_get_fetch_status("EX").fetched_items == 1
    assert len(_bank_content(store, "EX")) == 1
    assert store.exchange_get("EX") == collab

    _fetch(store, collab, {1: FakeIdRecord(pdq=PDQ_A)})
    with patch.object(store, "_delete_bank", side_effect=OSError("boom")):
        with pytest.raises(OSError):
            store.exchange_delete("EX")
    assert store.exchange_get_fetch_checkpoint("EX") is None
    assert store.exchange_get_fetch_status("EX").fetched_items == 0
    assert store.get_bank("EX") is not None
    assert store.exchange_get("EX") == collab

    store.exchange_delete("EX")
    assert store.get_bank("EX") is None
    assert store.exchange_get("EX") is None


def test_fetch_after_interrupted_exchange_bank_delete(tmp_path: pathlib.Path) -> None:
    """The next fetch finishes deleting the bank, so old content isn't kept"""
    store = _store(tmp_path)
    collab = _exchange(store)
    _fetch(store, collab, {1: FakeIdRecord(pdq=PDQ_A)})
    (old_id,) = _bank_content(store, "EX")
    with patch.object(
        FileCollaborationConfigStore,
        "_db_finish_delete",
        side_effect=KeyboardInterrupt,
    ):
        with pytest.raises(KeyboardInterrupt):
            store.exchange_delete("EX")
    assert store.exchange_get("EX") == collab
    assert _bank_content(store, "EX") == {}
    # Still listed, as every exchange's bank is
    assert store.get_bank("EX") == iface.BankConfig("EX", 1.0)

    _fetch(store, collab, {2: FakeIdRecord(pdq=PDQ_B)})
    content = _bank_content(store, "EX")
    assert [signals for _, signals in content.values()] == [{"pdq": PDQ_B}]
    assert old_id not in content
    assert store.bank_content_get_signals([old_id]) == {}


def test_commit_creates_missing_bank(tmp_path: pathlib.Path) -> None:
    """Exchanges made before exchanges had banks get one on their next fetch"""
    store = _store(tmp_path)
    collab = FakeIdKeyedAPI.make_collab("EX")
    store.update_collab(collab)
    assert store._stored_bank_names() == []
    _fetch(store, collab, {1: FakeIdRecord(pdq=PDQ_A)})
    assert store._stored_bank_names() == ["EX"]
    assert len(_bank_content(store, "EX")) == 1
