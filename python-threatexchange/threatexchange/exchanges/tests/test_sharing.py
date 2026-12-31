# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import fields
import typing as t

import pytest

from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.impl.file_api import LocalFileSignalExchangeAPI
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI
from threatexchange.exchanges.sharing import (
    SHARE_SETTINGS,
    TShareSetting,
    can_share,
    shares,
)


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
