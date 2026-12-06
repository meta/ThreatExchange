# Copyright (c) Meta Platforms, Inc. and affiliates.

from unittest.mock import patch

import pytest
from requests import Request
from requests.adapters import HTTPAdapter

from threatexchange.exchanges.clients.utils.common import make_exchange_http_adapter


def test_exchange_adapter_retry_policy_is_fresh():
    adapter = make_exchange_http_adapter()
    other = make_exchange_http_adapter()
    retries = adapter.max_retries

    assert adapter is not other
    assert retries is not other.max_retries
    assert retries.total == 4
    assert set(retries.status_forcelist) == {429, 500, 502, 503, 504}
    assert set(retries.allowed_methods) == {"HEAD", "GET", "OPTIONS"}
    assert retries.backoff_factor == 0.2


@pytest.mark.parametrize("timeout, expected", [(None, 60), ((2, 7), (2, 7))])
def test_exchange_adapter_timeout(timeout, expected):
    request = Request("GET", "https://example.invalid/").prepare()
    adapter = make_exchange_http_adapter()

    with patch.object(HTTPAdapter, "send") as send:
        adapter.send(request, timeout=timeout)

    send.assert_called_once_with(request, timeout=expected)
