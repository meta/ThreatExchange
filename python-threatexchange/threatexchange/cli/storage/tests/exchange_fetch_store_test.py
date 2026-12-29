# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Tests for fetching into FileExchangeAndBankStore: records, fetch status,
and the bank content each exchange gets from its records.
"""

from dataclasses import replace
import dbm
import importlib
import json
import pathlib
import time
import typing as t
from unittest.mock import patch

import pytest

from threatexchange.cli.storage import file_exchange_and_bank_store as febs
from threatexchange.cli.storage.file_exchange_and_bank_store import (
    FileExchangeAndBankStore,
    RecordLocalState,
    record_key_from_str,
    record_key_to_str,
)
from threatexchange.exchanges.clients.ncmec import hash_api as ncmec_hash_api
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
from threatexchange.exchanges.impl.ncmec_api import (
    NCMECCheckpoint,
    NCMECCollabConfig,
    NCMECSignalExchangeAPI,
)
from threatexchange.exchanges.impl.stop_ncii_api import StopNCIISignalMetadata
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.exchanges.tests.fake_exchange import (
    FakeCheckpoint,
    FakeIdKeyedAPI,
    FakeIdRecord,
    FakeSimpleUpdatesAPI,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.storage import interfaces as iface
from threatexchange.storage.interfaces import (
    ExchangeUploads,
    SignalUpload,
    UnsyncedOpinion,
    UploadState,
)

PDQ_A = "a" * 64
PDQ_B = "b" * 64
MD5_A = "a" * 32
CP1 = FakeCheckpoint(100)
CP2 = FakeCheckpoint(200)


def _ncmec_entry(
    id: str, *, classification: str = "A1", pdq: str = PDQ_A, deleted: bool = False
) -> ncmec_hash_api.NCMECEntryUpdate:
    return ncmec_hash_api.NCMECEntryUpdate(
        id=id,
        member_id=1,
        entry_type=ncmec_hash_api.NCMECEntryType.image,
        deleted=deleted,
        classification=classification,
        fingerprints={} if deleted else {"pdq": pdq},
        feedback={
            "pdq": [
                ncmec_hash_api.Feedback(
                    ncmec_hash_api.FeedbackType.upvote,
                    ncmec_hash_api.StatusResult(2, "ESP"),
                )
            ]
        },
    )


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


def _store(tmp_path: pathlib.Path) -> FileExchangeAndBankStore:
    store = FileExchangeAndBankStore(
        [StaticSampleSignalExchangeAPI, FakeIdKeyedAPI, _TagUnionAPI],
        tmp_path,
        signal_types=[PdqSignal, VideoMD5Signal],
    )
    store.collab_dir.mkdir(exist_ok=True)
    return store


def _exchange(
    store: FileExchangeAndBankStore,
    api: t.Type[FakeIdKeyedAPI] = FakeIdKeyedAPI,
    name: str = "EX",
) -> CollaborationConfigBase:
    collab = api.make_collab(name)
    store.exchange_update(collab, create=True)
    return collab


def _bank_content(
    store: FileExchangeAndBankStore, bank: str
) -> t.Dict[int, t.Tuple[iface.BankContentConfig, t.Dict[str, str]]]:
    """All content in a bank: id -> (config, signals)"""
    ids = {item.bank_content_id for item in store.bank_yield_content()}
    signals = store.bank_content_get_signals(ids)
    return {
        c.id: (c, signals[c.id])
        for c in store.bank_content_get(ids)
        if c.bank.name == bank
    }


def _signals(store: FileExchangeAndBankStore, bank: str) -> t.List[t.Dict]:
    return sorted(
        (s for _, s in _bank_content(store, bank).values()), key=lambda s: str(s)
    )


def _created_ts(store: FileExchangeAndBankStore) -> t.Dict[int, int]:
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
        _ncmec_entry("1"),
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
def test_record_json_roundtrip(value: t.Any) -> None:
    """Every API's record class must load back from JSON unchanged"""
    record = febs._ExchangeDataRecord(value, 3, RecordLocalState(opinion="x"))
    raw = febs._dump_record(record)
    assert febs._load_record(raw, type(value)) == record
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
    collab = CollaborationConfigBase("EX", api=StaticSampleSignalExchangeAPI.get_name())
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


def test_exchange_yield_data(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = CollaborationConfigBase("EX", api=StaticSampleSignalExchangeAPI.get_name())
    store.exchange_update(collab, create=True)
    # Never fetched: nothing, and no db is made for it
    assert list(store.exchange_yield_data("EX")) == []
    assert not any(store.exchange_data_dir.glob("*"))

    dat: dict = {
        ("pdq", PDQ_A): FetchedSignalMetadata(),
        ("video_md5", MD5_A): FetchedSignalMetadata(),
        ("pdq", "not a valid pdq"): FetchedSignalMetadata(),
    }
    store.exchange_commit_fetch(collab, None, dat, FakeCheckpoint())
    # Every record, with signals or not, keyed as fetched (tuples, not lists)
    assert dict(store.exchange_yield_data("EX")) == dat
    with pytest.raises(KeyError):
        list(store.exchange_yield_data("no such collab"))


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


@pytest.mark.parametrize("backend", ["gnu", "ndbm", "dumb", "sqlite3"])
def test_commit_in_batches(
    tmp_path: pathlib.Path, backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Batches give the same result as one, on every dbm backend"""
    try:
        mod = importlib.import_module(f"dbm.{backend}")
    except ImportError:
        pytest.skip(f"no dbm.{backend} on this platform")
    monkeypatch.setattr(dbm, "_defaultmod", mod)
    # dbm.open only fills this in when it picks the default itself
    monkeypatch.setitem(getattr(dbm, "_modules"), f"dbm.{backend}", mod)
    monkeypatch.setattr(febs, "_COMMIT_BATCH_SIZE", 2)
    store = _store(tmp_path)
    collab = _exchange(store)
    records = {i: FakeIdRecord(pdq=f"{i:064x}") for i in range(5)}
    store.exchange_commit_fetch(collab, None, dict(records), CP1)
    assert dbm.whichdb(str(store.bank_content_db_path)) == f"dbm.{backend}"

    updates: t.Dict[int, t.Optional[FakeIdRecord]] = {
        0: None,
        1: FakeIdRecord(md5=MD5_A),
        3: FakeIdRecord(tags=["no signals"]),
        5: FakeIdRecord(pdq=PDQ_A),
    }
    store.exchange_commit_fetch(collab, CP1, updates, CP2)
    assert {i: signals for i, (_, signals) in _bank_content(store, "EX").items()} == {
        2: {"video_md5": MD5_A},
        3: {"pdq": f"{2:064x}"},
        5: {"pdq": f"{4:064x}"},
        6: {"pdq": PDQ_A},
    }
    assert store.exchange_get_fetch_status("EX").fetched_items == 5
    assert store.exchange_get_fetch_checkpoint("EX") == CP2


def test_failed_commit_keeps_records_before_failure(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)
    dat: dict = {1: FakeIdRecord(pdq=PDQ_A), 2: "not a record"}
    with pytest.raises(Exception):
        store.exchange_commit_fetch(collab, None, dat, CP1)
    assert store.exchange_get_data("EX", 1) == FakeIdRecord(pdq=PDQ_A)
    assert _signals(store, "EX") == [{"pdq": PDQ_A}]
    assert store.exchange_get_fetch_checkpoint("EX") is None


@pytest.mark.parametrize("completed_steps", [0, 1, 2, 3])
def test_interrupted_commit_is_repaired_by_next_fetch(
    tmp_path: pathlib.Path, completed_steps: int
) -> None:
    """Stopping between the writes to the two dbms doesn't orphan content"""
    store = _store(tmp_path)
    collab = _exchange(store)
    old = {i: FakeIdRecord(pdq=f"{i:064x}") for i in range(3)}
    store.exchange_commit_fetch(collab, None, dict(old), CP1)

    updates: t.Dict[int, t.Optional[FakeIdRecord]] = {
        0: None,
        1: FakeIdRecord(pdq=PDQ_A),
        3: FakeIdRecord(pdq=PDQ_B),
    }
    real, steps = febs.dbm_transaction, 0

    def interrupted(db: t.Any) -> t.Any:
        nonlocal steps
        steps += 1
        if steps > completed_steps:
            raise KeyboardInterrupt
        return real(db)

    with patch.object(febs, "dbm_transaction", interrupted):
        with pytest.raises(KeyboardInterrupt):
            store.exchange_commit_fetch(collab, CP1, dict(updates), CP2)
    assert store.exchange_get_fetch_checkpoint("EX") == CP1

    def check_points_back() -> None:
        for content_id, (cfg, _) in _bank_content(store, "EX").items():
            [key] = cfg.collab_metadata["EX"]
            with store._open_exchange_data("EX") as db:
                record = febs._load_record(db[key.encode()], FakeIdRecord)
            assert record.bank_content_id == content_id

    check_points_back()
    # An id in a record whose content wasn't written isn't given to others
    store.bank_update(iface.BankConfig("OTHER", 1.0), create=True)
    other_id = store.bank_add_content("OTHER", {PdqSignal: PDQ_A})

    store.exchange_commit_fetch(collab, CP1, dict(updates), CP2)
    check_points_back()
    assert _signals(store, "EX") == [
        {"pdq": f"{2:064x}"},
        {"pdq": PDQ_A},
        {"pdq": PDQ_B},
    ]
    assert store.bank_content_get_signals([other_id]) == {other_id: {"pdq": PDQ_A}}


def test_content_added_during_commit_gets_its_own_id(tmp_path: pathlib.Path) -> None:
    """Such as `tx label` running during a fetch. Some dbms lock it out instead."""
    store = _store(tmp_path)
    collab = _exchange(store)
    store.bank_update(iface.BankConfig("OTHER", 1.0), create=True)
    if dbm.whichdb(str(store.bank_content_db_path)) != "dbm.sqlite3":
        pytest.skip("needs a dbm that can be opened twice")
    added = []
    real = FakeIdKeyedAPI.fetch_value_merge

    def add_then_merge(old: t.Any, new: t.Any) -> t.Any:
        added.append(store.bank_add_content("OTHER", {PdqSignal: PDQ_B}))
        return real(old, new)

    with patch.object(FakeIdKeyedAPI, "fetch_value_merge", add_then_merge):
        store.exchange_commit_fetch(
            collab, None, {i: FakeIdRecord(pdq=PDQ_A) for i in range(2)}, CP1
        )
    assert len(_bank_content(store, "EX")) == 2
    assert list(_bank_content(store, "OTHER")) == added
    new_id = store.bank_add_content("OTHER", {PdqSignal: PDQ_B})
    assert new_id not in added
    assert len(_bank_content(store, "EX")) == 2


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
    store: FileExchangeAndBankStore, name: str, key: t.Any
) -> RecordLocalState:
    with store._open_exchange_data(name) as db:
        return febs._load_record(
            db[record_key_to_str(key).encode()], FakeIdRecord
        ).local


def _set_record_local(
    store: FileExchangeAndBankStore, name: str, key: t.Any, **kwargs: t.Any
) -> None:
    db_key = record_key_to_str(key).encode()
    with store._open_exchange_data(name) as db:
        record = febs._load_record(db[db_key], FakeIdRecord)
        record.local = replace(record.local, **kwargs)
        db[db_key] = febs._dump_record(record)


def test_set_opinion(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = CollaborationConfigBase("EX", api=FakeIdKeyedAPI.get_name())
    store.exchange_update(collab, create=True)
    record = FakeIdRecord(pdq=PDQ_A)
    store.exchange_commit_fetch(collab, None, {1: record}, CP1)
    content = _bank_content(store, "EX")
    positive = SignalOpinionCategory.POSITIVE_CLASS
    negative = SignalOpinionCategory.NEGATIVE_CLASS

    store.exchange_set_opinion("EX", 1, positive, [VideoMD5Signal])
    local = _record_local(store, "EX", 1)
    assert (local.opinion, local.opinion_synced) == ("POSITIVE_CLASS", False)
    assert local.opinion_signal_types == ["video_md5"]
    assert local.opinion_ts is not None

    # The same opinion adds signal types, and needs syncing again
    _set_record_local(store, "EX", 1, opinion_synced=True)
    store.exchange_set_opinion("EX", 1, positive, [PdqSignal])
    local = _record_local(store, "EX", 1)
    assert local.opinion_signal_types == ["pdq", "video_md5"]
    assert not local.opinion_synced

    # Another opinion replaces it
    store.exchange_set_opinion("EX", 1, negative, [PdqSignal])
    local = _record_local(store, "EX", 1)
    assert local.opinion == "NEGATIVE_CLASS"
    assert local.opinion_signal_types == ["pdq"]

    # What was fetched isn't changed
    assert store.exchange_get_data("EX", 1) == record
    assert _bank_content(store, "EX") == content
    with pytest.raises(KeyError, match="No data"):
        store.exchange_set_opinion("EX", 2, positive, [PdqSignal])
    with pytest.raises(KeyError, match="No such collaboration"):
        store.exchange_set_opinion("NOPE", 1, positive, [PdqSignal])


def test_match_opinion(tmp_path: pathlib.Path) -> None:
    """ON_PLATFORM records a match, but never replaces an opinion"""
    store = _store(tmp_path)
    collab = _exchange(store)
    store.exchange_commit_fetch(
        collab, None, {i: FakeIdRecord(pdq=PDQ_A) for i in (1, 2)}, CP1
    )
    matched = SignalOpinionCategory.ON_PLATFORM
    positive = SignalOpinionCategory.POSITIVE_CLASS

    store.exchange_set_opinion("EX", 1, matched, [PdqSignal])
    local = _record_local(store, "EX", 1)
    assert (local.opinion, local.opinion_synced) == ("ON_PLATFORM", False)
    assert local.opinion_signal_types == ["pdq"]

    # Matching again changes nothing, whether the match was shared or not
    store.exchange_set_opinion("EX", 1, matched, [VideoMD5Signal])
    assert _record_local(store, "EX", 1) == local
    _set_record_local(store, "EX", 1, opinion_synced=True)
    store.exchange_set_opinion("EX", 1, matched, [PdqSignal])
    assert _record_local(store, "EX", 1).opinion_synced

    # Feedback replaces a match
    store.exchange_set_opinion("EX", 1, positive, [PdqSignal])
    local = _record_local(store, "EX", 1)
    assert (local.opinion, local.opinion_synced) == ("POSITIVE_CLASS", False)

    # A match doesn't replace feedback, shared or not
    store.exchange_set_opinion("EX", 1, matched, [PdqSignal])
    assert _record_local(store, "EX", 1) == local
    store.exchange_set_opinion("EX", 2, positive, [PdqSignal])
    _set_record_local(store, "EX", 2, opinion_synced=True)
    store.exchange_set_opinion("EX", 2, matched, [PdqSignal])
    local = _record_local(store, "EX", 2)
    assert (local.opinion, local.opinion_synced) == ("POSITIVE_CLASS", True)


def test_set_opinion_returns_pending(tmp_path: pathlib.Path) -> None:
    """True when the record's opinion is now the one given, not yet synced"""
    store = _store(tmp_path)
    collab = _exchange(store)
    store.exchange_commit_fetch(collab, None, {1: FakeIdRecord(pdq=PDQ_A)}, CP1)
    matched = SignalOpinionCategory.ON_PLATFORM
    positive = SignalOpinionCategory.POSITIVE_CLASS

    assert store.exchange_set_opinion("EX", 1, matched, [PdqSignal])
    # Still pending, so matching again retries it
    assert store.exchange_set_opinion("EX", 1, matched, [PdqSignal])
    store.exchange_mark_opinion_synced("EX", 1, matched)
    assert _record_local(store, "EX", 1).opinion_synced
    assert not store.exchange_set_opinion("EX", 1, matched, [PdqSignal])
    assert store.exchange_set_opinion("EX", 1, positive, [PdqSignal])
    assert not store.exchange_set_opinion("EX", 1, matched, [PdqSignal])


def test_mark_opinion_synced(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)
    store.exchange_commit_fetch(collab, None, {1: FakeIdRecord(pdq=PDQ_A)}, CP1)
    matched = SignalOpinionCategory.ON_PLATFORM
    positive = SignalOpinionCategory.POSITIVE_CLASS

    # A label stored while the match was sent stays unsynced
    store.exchange_set_opinion("EX", 1, matched, [PdqSignal])
    store.exchange_set_opinion("EX", 1, positive, [PdqSignal])
    store.exchange_mark_opinion_synced("EX", 1, matched)
    local = _record_local(store, "EX", 1)
    assert (local.opinion, local.opinion_synced) == ("POSITIVE_CLASS", False)
    store.exchange_mark_opinion_synced("EX", 1, positive)
    assert _record_local(store, "EX", 1).opinion_synced

    # A record that's gone is a no-op
    store.exchange_mark_opinion_synced("EX", 2, positive)
    with pytest.raises(KeyError):
        store.exchange_get_data("EX", 2)


def test_yield_unsynced_opinions(tmp_path: pathlib.Path) -> None:
    store = _store(tmp_path)
    collab = _exchange(store)
    store.exchange_commit_fetch(
        collab, None, {i: FakeIdRecord(pdq=PDQ_A) for i in range(1, 8)}, CP1
    )
    matched = SignalOpinionCategory.ON_PLATFORM
    positive = SignalOpinionCategory.POSITIVE_CLASS
    assert list(store.exchange_yield_unsynced_opinions("EX")) == []

    for i in range(1, 6):
        store.exchange_set_opinion("EX", i, matched, [PdqSignal])
    store.exchange_set_opinion("EX", 6, positive, [VideoMD5Signal])
    store.exchange_mark_opinion_synced("EX", 5, matched)
    # A signal type the store doesn't know is left out
    _set_record_local(store, "EX", 4, opinion_signal_types=["pdq", "nope"])

    # Marking each synced while iterating, in small batches, yields each once
    seen = []
    for item in store.exchange_yield_unsynced_opinions("EX", batch_size=2):
        seen.append(item)
        store.exchange_mark_opinion_synced("EX", item.key, item.opinion)
    assert sorted(seen, key=lambda i: i.key) == [
        UnsyncedOpinion(i, FakeIdRecord(pdq=PDQ_A), matched, [PdqSignal])
        for i in range(1, 5)
    ] + [UnsyncedOpinion(6, FakeIdRecord(pdq=PDQ_A), positive, [VideoMD5Signal])]
    assert list(store.exchange_yield_unsynced_opinions("EX")) == []


def test_old_record_local_state_loads() -> None:
    """State stored with fields that were removed still loads"""
    raw = json.dumps(
        {
            "value": {"owner": 1, "tags": [], "md5": None, "pdq": PDQ_A},
            "bank_content_id": 3,
            "local": {
                "opinion": "POSITIVE_CLASS",
                "opinion_ts": 5,
                "opinion_signal_types": ["pdq"],
                "opinion_synced": False,
                "pending_seen_ts": None,
                "last_sync_error": None,
                "fetch_generation": 2,
            },
        }
    ).encode()
    assert febs._load_record(raw, FakeIdRecord).local == RecordLocalState(
        opinion="POSITIVE_CLASS",
        opinion_ts=5,
        opinion_signal_types=["pdq"],
        opinion_synced=False,
        fetch_generation=2,
    )


def _fetch(
    store: FileExchangeAndBankStore,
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


def test_ncmec_fetches(tmp_path: pathlib.Path) -> None:
    """NCMEC's fetched records aren't the class they're converted to for matching"""
    store = FileExchangeAndBankStore(
        [NCMECSignalExchangeAPI], tmp_path, signal_types=[PdqSignal]
    )
    store.collab_dir.mkdir()
    collab = NCMECCollabConfig(
        name="NCMEC",
        enabled=True,
        environment=ncmec_hash_api.NCMECEnvironment.test_Industry,
    )
    store.exchange_update(collab, create=True)

    def fetch(
        updates: t.Dict[str, ncmec_hash_api.NCMECEntryUpdate],
        old: t.Optional[NCMECCheckpoint],
        new: NCMECCheckpoint,
    ) -> None:
        store.exchange_start_fetch("NCMEC")
        store.exchange_commit_fetch(collab, old, dict(updates), new)
        store.exchange_complete_fetch("NCMEC", is_up_to_date=True, exception=False)

    cp1, cp2 = NCMECCheckpoint(100), NCMECCheckpoint(200)
    first = {f"1-{i}": _ncmec_entry(i) for i in ("a", "b", "c")}
    fetch(first, None, cp1)
    assert store.exchange_get_data("NCMEC", "1-a") == first["1-a"]
    assert _signals(store, "NCMEC") == [{"pdq": PDQ_A}] * 3

    changed = _ncmec_entry("a", classification="B2", pdq=PDQ_B)
    fetch({"1-a": changed, "1-b": _ncmec_entry("b", deleted=True)}, cp1, cp2)
    assert store.exchange_get_data("NCMEC", "1-a") == changed
    with pytest.raises(KeyError):
        store.exchange_get_data("NCMEC", "1-b")
    assert _signals(store, "NCMEC") == [{"pdq": PDQ_A}, {"pdq": PDQ_B}]

    store.exchange_request_full_refetch("NCMEC")
    fetch({"1-a": changed}, None, cp2)
    assert _signals(store, "NCMEC") == [{"pdq": PDQ_B}]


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
    with patch.object(febs, "delete_dbm", side_effect=OSError("boom")):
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
        FileExchangeAndBankStore,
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


def test_uploads(tmp_path: pathlib.Path) -> None:
    api = FakeSimpleUpdatesAPI
    store = FileExchangeAndBankStore([api], tmp_path)
    store.collab_dir.mkdir()
    for name in ("A", "B"):
        store.exchange_update(api.make_collab(name), create=True)
    assert list(store.exchange_yield_upload_state("A")) == []

    def upload(name: str, system: str, *signals: SignalUpload) -> ExchangeUploads:
        return ExchangeUploads(name, system, "1", list(signals))

    # Several signals of one type, and every kind of record key as an id
    first = upload(
        "A",
        "bank_content",
        SignalUpload("url", "a"),
        SignalUpload("url", "b", UploadState.UPLOAD_ATTEMPTED),
        SignalUpload("url", "c", UploadState.UNSUPPORTED),
        SignalUpload("url", "d", UploadState.UPLOADED),
        SignalUpload("url", "e", UploadState.UPLOADED, "7"),
        SignalUpload("url", "f", UploadState.UPLOADED, 7),
        SignalUpload("url", "g", UploadState.UPLOADED, ("url", "g")),
    )
    # Only one part of the key differs from the first
    other_system = upload("A", "other", SignalUpload("url", "a"))
    other_exchange = upload("B", "bank_content", SignalUpload("url", "a"))
    store.exchange_set_upload_state([first, other_system, other_exchange])

    reopened = FileExchangeAndBankStore([api], tmp_path)
    # In batches smaller than what is stored
    by_system = {
        u.system: u for u in reopened.exchange_yield_upload_state("A", batch_size=1)
    }
    assert by_system == {"bank_content": first, "other": other_system}
    assert list(reopened.exchange_yield_upload_state("B")) == [other_exchange]

    # Setting it again replaces it
    changed = upload("B", "bank_content", SignalUpload("url", "z"))
    store.exchange_set_upload_state([changed])
    assert list(store.exchange_yield_upload_state("B")) == [changed]

    with pytest.raises(KeyError):
        store.exchange_set_upload_state([upload("NOPE", "other")])

    # Deleted with the exchange, so a new one with the name starts clean
    store.exchange_delete("A")
    assert list(store.exchange_yield_upload_state("A")) == []
    store.exchange_update(api.make_collab("A"), create=True)
    assert list(store.exchange_yield_upload_state("A")) == []
    assert list(store.exchange_yield_upload_state("B")) == [changed]
