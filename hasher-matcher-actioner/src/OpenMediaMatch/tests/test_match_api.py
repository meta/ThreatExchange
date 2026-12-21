# Copyright (c) Meta Platforms, Inc. and affiliates.

import datetime
from types import SimpleNamespace
import typing as t
from unittest.mock import Mock

import pytest
from flask import Flask
from flask.testing import FlaskClient
from flask_apscheduler import APScheduler

from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.exchanges.signal_exchange_api import TSignalExchangeAPICls
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI

from OpenMediaMatch.tests.utils import app

from OpenMediaMatch.background_tasks import fetcher, build_index
from OpenMediaMatch.blueprints import matching
from OpenMediaMatch.blueprints.matching import TMatchByBank
from OpenMediaMatch.persistence import get_storage
from threatexchange.storage.interfaces import SignalExchangeAPIConfig, BankConfig


@pytest.fixture()
def client_with_sample_data(app) -> FlaskClient:
    storage = get_storage()
    storage.exchange_api_config_update(
        SignalExchangeAPIConfig(
            t.cast(TSignalExchangeAPICls, StaticSampleSignalExchangeAPI)
        )
    )
    storage.exchange_update(
        StaticSampleSignalExchangeAPI.get_config_cls()(
            name="SAMPLE",
            api=StaticSampleSignalExchangeAPI.get_name(),
            enabled=True,
        ),
        create=True,
    )
    fetcher.fetch_all(storage, storage.get_signal_type_configs())
    build_index.build_all_indices(storage, storage, storage)

    client = app.test_client()
    assert client.get("/status").status_code == 200
    return client


def test_raw_lookups(client_with_sample_data: FlaskClient):
    client = client_with_sample_data

    storage = get_storage()
    assert set(storage.get_signal_type_configs()) == {
        PdqSignal.get_name(),
        VideoMD5Signal.get_name(),
    }
    for sig_name, signal_cfg in storage.get_signal_type_configs().items():
        assert signal_cfg.enabled

        # For each type, just lookup one signal
        sig_str = signal_cfg.signal_type.get_examples()[0]

        query_str = {"signal": sig_str, "signal_type": sig_name}

        resp = client.get("/m/raw_lookup", query_string=query_str)
        assert resp.status_code == 200
        match_count = len(resp.json["matches"])  # type: ignore
        assert match_count >= 1

        # With distance
        query_str["include_distance"] = True  # type: ignore
        resp = client.get("/m/raw_lookup", query_string=query_str)
        assert resp.status_code == 200
        with_dist_matches = resp.json["matches"]  # type: ignore
        assert len(with_dist_matches) == match_count

        for match in with_dist_matches:
            assert "bank_content_id" in match
            assert "distance" in match


def test_lookups(client_with_sample_data: FlaskClient):
    client = client_with_sample_data

    storage = get_storage()
    # sanity check
    assert set(storage.get_signal_type_configs()) == {
        PdqSignal.get_name(),
        VideoMD5Signal.get_name(),
    }
    for sig_name, signal_cfg in storage.get_signal_type_configs().items():
        assert signal_cfg.enabled

        # For each type, just lookup one signal
        sig_str = signal_cfg.signal_type.get_examples()[0]

        query_str = {"signal": sig_str, "signal_type": sig_name}

        resp = client.get("/m/lookup", query_string=query_str)
        assert resp.status_code == 200
        resp_json = t.cast(TMatchByBank, resp.json)
        assert len(resp_json) == 1
        assert "SAMPLE" in resp_json
        with_dist_matches = resp_json["SAMPLE"]
        assert len(with_dist_matches) > 0

        for match in with_dist_matches:
            assert "bank_content_id" in match
            assert "distance" in match


@pytest.fixture()
def client_with_multi_bank_data(app) -> FlaskClient:
    """Fixture that sets up multiple banks with sample data for testing bank filtering."""
    storage = get_storage()

    # Create multiple banks
    storage.bank_update(BankConfig("BANK_A", 1.0), create=True)
    storage.bank_update(BankConfig("BANK_B", 1.0), create=True)
    storage.bank_update(BankConfig("BANK_C", 1.0), create=True)

    # Add content to each bank using PDQ signals
    pdq_signal = PdqSignal.get_examples()[0]
    storage.bank_add_content("BANK_A", {PdqSignal: pdq_signal})
    storage.bank_add_content("BANK_B", {PdqSignal: pdq_signal})
    storage.bank_add_content("BANK_C", {PdqSignal: pdq_signal})

    # Build indices
    build_index.build_all_indices(storage, storage, storage)

    client = app.test_client()
    assert client.get("/status").status_code == 200
    return client


def test_raw_lookup_with_bank_filter(client_with_multi_bank_data: FlaskClient):
    """Test /m/raw_lookup endpoint with bank filtering."""
    client = client_with_multi_bank_data

    sig_str = PdqSignal.get_examples()[0]
    query_str = {"signal": sig_str, "signal_type": PdqSignal.get_name()}

    # Test without bank filter - should return all banks
    resp = client.get("/m/raw_lookup", query_string=query_str)
    assert resp.status_code == 200
    all_matches = resp.json["matches"]  # type: ignore
    assert len(all_matches) == 3  # One from each bank

    # Test filtering by single bank
    query_str["banks"] = "BANK_A"
    resp = client.get("/m/raw_lookup", query_string=query_str)
    assert resp.status_code == 200
    bank_a_matches = resp.json["matches"]  # type: ignore
    assert len(bank_a_matches) == 1

    # Test filtering by multiple banks
    query_str["banks"] = "BANK_A,BANK_B"
    resp = client.get("/m/raw_lookup", query_string=query_str)
    assert resp.status_code == 200
    multi_bank_matches = resp.json["matches"]  # type: ignore
    assert len(multi_bank_matches) == 2

    # Test filtering by non-existent bank
    query_str["banks"] = "NON_EXISTENT_BANK"
    resp = client.get("/m/raw_lookup", query_string=query_str)
    assert resp.status_code == 200
    no_matches = resp.json["matches"]  # type: ignore
    assert len(no_matches) == 0


def test_raw_lookup_with_distance_and_bank_filter(
    client_with_multi_bank_data: FlaskClient,
):
    """Test /m/raw_lookup with both distance and bank filtering."""
    client = client_with_multi_bank_data

    sig_str = PdqSignal.get_examples()[0]
    query_str = {
        "signal": sig_str,
        "signal_type": PdqSignal.get_name(),
        "include_distance": True,
        "banks": "BANK_A,BANK_B",
    }

    resp = client.get("/m/raw_lookup", query_string=query_str)
    assert resp.status_code == 200
    matches = resp.json["matches"]  # type: ignore
    assert len(matches) == 2

    for match in matches:
        assert "bank_content_id" in match
        assert "distance" in match


def test_lookup_with_bank_filter(client_with_multi_bank_data: FlaskClient):
    """Test /m/lookup endpoint with bank filtering."""
    client = client_with_multi_bank_data

    sig_str = PdqSignal.get_examples()[0]
    query_str = {"signal": sig_str, "signal_type": PdqSignal.get_name()}

    # Test without bank filter - should return all banks
    resp = client.get("/m/lookup", query_string=query_str)
    assert resp.status_code == 200
    resp_json = t.cast(TMatchByBank, resp.json)
    assert len(resp_json) == 3
    assert "BANK_A" in resp_json
    assert "BANK_B" in resp_json
    assert "BANK_C" in resp_json

    # Test filtering by single bank
    query_str["banks"] = "BANK_A"
    resp = client.get("/m/lookup", query_string=query_str)
    assert resp.status_code == 200
    resp_json = t.cast(TMatchByBank, resp.json)
    assert len(resp_json) == 1
    assert "BANK_A" in resp_json
    assert len(resp_json["BANK_A"]) > 0

    # Test filtering by multiple banks
    query_str["banks"] = "BANK_A,BANK_C"
    resp = client.get("/m/lookup", query_string=query_str)
    assert resp.status_code == 200
    resp_json = t.cast(TMatchByBank, resp.json)
    assert len(resp_json) == 2
    assert "BANK_A" in resp_json
    assert "BANK_C" in resp_json
    assert "BANK_B" not in resp_json

    # Test filtering by non-existent bank
    query_str["banks"] = "NON_EXISTENT_BANK"
    resp = client.get("/m/lookup", query_string=query_str)
    assert resp.status_code == 200
    resp_json = t.cast(TMatchByBank, resp.json)
    assert len(resp_json) == 0


def test_lookup_matched_signal(
    client_with_multi_bank_data: FlaskClient, monkeypatch: pytest.MonkeyPatch
):
    client = client_with_multi_bank_data
    client.application.config["ROLE_HASHER"] = False
    stored = PdqSignal.get_examples()[0]
    # A near match distinguishes the bank's signal from the submitted signal.
    near_match = f"{int(stored, 16) ^ 1:064x}"
    query = {"signal": near_match, "signal_type": "pdq", "banks": "BANK_A,BANK_C"}
    storage = get_storage()
    read_signals = Mock(wraps=storage.bank_content_get_signals)
    monkeypatch.setattr(storage, "bank_content_get_signals", read_signals)

    default = client.get("/m/lookup", query_string=query)
    assert default.status_code == 200
    matches = default.get_json()
    assert set(matches) == {"BANK_A", "BANK_C"}
    for bank in matches.values():
        assert len(bank) == 1
        assert set(bank[0]) == {"bank_content_id", "distance"}
    read_signals.assert_not_called()

    query["include_matched_signal"] = "true"
    response = client.get("/m/lookup", query_string=query)
    assert response.status_code == 200
    assert response.get_json() == {
        name: [{**bank[0], "matched_signal": stored}] for name, bank in matches.items()
    }
    read_signals.assert_called_once()
    assert set(read_signals.call_args.args[0]) == {
        bank[0]["bank_content_id"] for bank in matches.values()
    }

    read_signals.reset_mock()
    query["banks"] = "NON_EXISTENT_BANK"
    assert client.get("/m/lookup", query_string=query).get_json() == {}
    read_signals.assert_not_called()


def test_index_cache_loads_soon_after_startup(monkeypatch):
    class FakeStorage:
        def get_signal_type_configs(self):
            return {"pdq": SimpleNamespace(signal_type=PdqSignal)}

    class FakeScheduler:
        def __init__(self, app):
            self.app = app
            self.jobs: dict[str, dict] = {}

        def add_job(self, id, func, **kwargs):
            self.jobs[id] = kwargs

    monkeypatch.setattr(matching, "get_storage", FakeStorage)
    flask_app = Flask(__name__)
    flask_app.config["TASK_INDEX_CACHE_INTERVAL_SECONDS"] = 600
    scheduler = FakeScheduler(flask_app)
    start = datetime.datetime.now()
    matching.initiate_index_cache(flask_app, t.cast(APScheduler, scheduler))

    job = scheduler.jobs["Match Index Refresh[pdq]"]
    assert job["seconds"] == 600
    assert job["next_run_time"] - start < datetime.timedelta(seconds=5)
