# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

import pytest

from threatexchange.exchanges.impl.fb_threatexchange_api import (
    FBThreatExchangeSignalExchangeAPI,
)
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI
from threatexchange.exchanges.impl.ncmec_api import NCMECSignalExchangeAPI
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.exchanges.impl.stop_ncii_api import StopNCIISignalExchangeAPI
from threatexchange.exchanges.impl.techagainstterrorism_api import (
    TATSignalExchangeAPI,
)
from threatexchange.exchanges.write_api_mixins import (
    ExchangeWithMatchedOnPlatform,
    ExchangeWithReviewFeedback,
    ExchangeWithUpload,
)

_MIXINS: t.List[type] = [
    ExchangeWithMatchedOnPlatform,
    ExchangeWithReviewFeedback,
    ExchangeWithUpload,
]


@pytest.mark.parametrize("mixin", _MIXINS)
def test_unimplemented_mixin_cannot_be_instantiated(mixin: type) -> None:
    class Unimplemented(mixin):
        pass

    with pytest.raises(TypeError, match="abstract"):
        Unimplemented()


def test_capabilities_of_builtin_apis() -> None:
    for mixin in _MIXINS:
        assert issubclass(LocalFileSignalExchangeAPI, mixin)
        for api in (
            FBThreatExchangeSignalExchangeAPI,
            NCMECSignalExchangeAPI,
            StaticSampleSignalExchangeAPI,
            StopNCIISignalExchangeAPI,
            TATSignalExchangeAPI,
        ):
            assert not issubclass(api, mixin), api.get_name()
