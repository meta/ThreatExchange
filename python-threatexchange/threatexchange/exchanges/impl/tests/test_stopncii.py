# Copyright (c) Meta Platforms, Inc. and affiliates.

import pytest
import typing as t

from threatexchange.exchanges.fetch_state import AggregateSignalOpinionCategory
from threatexchange.exchanges.clients.stopncii.tests.test_api import api

from threatexchange.exchanges.impl.stop_ncii_api import StopNCIISignalExchangeAPI
from threatexchange.exchanges.collab_config import CollaborationConfigBase

from threatexchange.exchanges.clients.stopncii.api import (
    FetchHashesResponse,
    StopNCIIAPI,
    StopNCIICaseStatus,
    StopNCIIHashRecord,
    StopNCIISignalType,
)


@pytest.fixture
def exchange(api: StopNCIIAPI):
    collab = CollaborationConfigBase("Test", api=StopNCIISignalExchangeAPI.get_name())
    return StopNCIISignalExchangeAPI(collab, api)


def test_fetch(exchange: StopNCIISignalExchangeAPI, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("time.time", lambda: 10**8)
    it = exchange.fetch_iter([], None)
    delta = next(it)

    assert len(delta.updates) == 2

    assert delta.checkpoint.get_progress_timestamp() == 1625175071
    assert delta.checkpoint.is_stale() is False
    assert delta.checkpoint.update_time == 1625175071
    assert delta.checkpoint.last_fetch_time == 10**8

    updates = delta.updates
    assert {t[0] for t in updates} == {"pdq"}

    tt = tuple(updates.values())
    a = tt[0]
    b = tt[1]
    assert a is not None
    assert b is not None
    assert len(a.feedbacks) == 0
    ao = a.get_as_aggregate_opinion()
    assert ao.category == AggregateSignalOpinionCategory.INVESTIGATION_SEED
    assert ao.tags == set()

    assert len(b.feedbacks) == 0
    bo = b.get_as_aggregate_opinion()
    assert bo.category == AggregateSignalOpinionCategory.INVESTIGATION_SEED
    assert bo.tags == set()

    # Second fetch
    delta = next(it)
    assert len(delta.updates) == 1
    assert "pdq" == tuple(delta.updates)[0][0]
    a = tuple(delta.updates.values())[0]
    assert a is not None
    ao = a.get_as_aggregate_opinion()
    assert ao.category == AggregateSignalOpinionCategory.POSITIVE_CLASS
    assert ao.tags == {"Nude", "Objectionable"}

    assert next(it, None) is None  # We fetched everything


@pytest.mark.parametrize(
    "status", [StopNCIICaseStatus.Withdrawn, StopNCIICaseStatus.Deleted]
)
def test_fetch_deletes_inactive_hashes(
    exchange: StopNCIISignalExchangeAPI,
    monkeypatch: pytest.MonkeyPatch,
    status: StopNCIICaseStatus,
) -> None:
    def response(hash_status: StopNCIICaseStatus) -> FetchHashesResponse:
        record = StopNCIIHashRecord(
            lastModtimestamp=1,
            signalType=StopNCIISignalType.ImagePDQ,
            hashValue="a" * 64,
            hashStatus=hash_status,
            caseNumbers={},
        )
        return FetchHashesResponse(1, None, 1, False, [record])

    monkeypatch.setattr(
        exchange.api,
        "fetch_hashes_iter",
        lambda **_: iter([response(StopNCIICaseStatus.Active), response(status)]),
    )
    active, inactive = exchange.fetch_iter([], None)
    key = ("pdq", "a" * 64)
    assert active.updates[key] is not None
    # None tells the caller to delete its stored copy
    assert inactive.updates == {key: None}
