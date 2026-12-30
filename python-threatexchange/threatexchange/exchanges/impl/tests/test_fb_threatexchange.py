# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.impl.fb_threatexchange_api import (
    FBThreatExchangeCollabConfig,
    FBThreatExchangeIndicatorRecord,
    FBThreatExchangeOpinion,
    FBThreatExchangeSignalExchangeAPI,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.trend_query import TrendQuerySignal


def _record(owner: int) -> FBThreatExchangeIndicatorRecord:
    return FBThreatExchangeIndicatorRecord(
        [
            FBThreatExchangeOpinion(
                False, SignalOpinionCategory.POSITIVE_CLASS, set(), owner, None
            )
        ]
    )


def test_convert_to_normalized_signals() -> None:
    collab = FBThreatExchangeCollabConfig(name="FB", privacy_group=1)
    fetched: t.Dict[t.Tuple[str, str], t.Optional[FBThreatExchangeIndicatorRecord]] = {
        ("HASH_VIDEO_MD5", "AB" * 16): _record(1),
        ("HASH_VIDEO_MD5", "ab" * 16): _record(2),
        ("HASH_VIDEO_MD5", "not an md5"): _record(3),
        ("TREND_QUERY", "{}"): _record(4),
    }
    converted = FBThreatExchangeSignalExchangeAPI.naive_convert_to_signal_type(
        [VideoMD5Signal, TrendQuerySignal], collab, fetched
    )
    owners = {
        s_type: {s: [o.owner_app_id for o in r.opinions] for s, r in signals.items()}
        for s_type, signals in converted.items()
    }
    assert owners == {VideoMD5Signal: {"ab" * 16: [1, 2]}}
