# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import fields
import typing as t

import pytest

from threatexchange.exchanges.collab_config import CollaborationConfigBase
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
    SHARE_SETTINGS,
    ExchangeWithMatchedOnPlatform,
    ExchangeWithReviewFeedback,
    ExchangeWithUpload,
    TShareSetting,
    can_share,
    is_set_to_share,
    shares,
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


def test_every_setting_is_covered() -> None:
    names = [
        f.name for f in fields(CollaborationConfigBase) if f.name.startswith("share_")
    ]
    assert names == list(SHARE_SETTINGS) == list(t.get_args(TShareSetting))


@pytest.mark.parametrize("setting", SHARE_SETTINGS)
def test_shares(setting: TShareSetting) -> None:
    able, unable = LocalFileSignalExchangeAPI, StaticSampleSignalExchangeAPI
    assert can_share(able, setting)
    assert not can_share(unable, setting)
    assert not can_share(None, setting)

    collab = CollaborationConfigBase("EX", api=able.get_name())
    assert not shares(collab, able, setting)  # Off by default
    setattr(collab, setting, True)
    assert [s for s in SHARE_SETTINGS if shares(collab, able, s)] == [setting]
    assert not shares(collab, unable, setting)
    assert not shares(collab, None, setting)
    collab.enabled = False
    assert not shares(collab, able, setting)


def test_unknown_share_setting() -> None:
    collab = CollaborationConfigBase("EX", api="local_file")
    with pytest.raises(ValueError, match="unknown share setting: enabled"):
        is_set_to_share(collab, t.cast(TShareSetting, "enabled"))
