# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

from threatexchange.exchanges.clients.fb_threatexchange.threat_updates import (
    ThreatUpdateJSON,
)
from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.impl.fb_threatexchange_api import (
    FBThreatExchangeCollabConfig,
    FBThreatExchangeIndicatorRecord,
    FBThreatExchangeOpinion,
    FBThreatExchangeSignalExchangeAPI,
    _merge_record_for_signal_type,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.trend_query import TrendQuerySignal
from threatexchange.signal_type.url import URLSignal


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


def test_convert_url_indicators() -> None:
    collab = FBThreatExchangeCollabConfig(name="FB", privacy_group=1)
    fetched: t.Dict[t.Tuple[str, str], t.Optional[FBThreatExchangeIndicatorRecord]] = {
        ("URI", "https://example.com/a"): _record(1),
        ("RAW_URI", "https://example.com/b"): _record(2),
    }
    converted = FBThreatExchangeSignalExchangeAPI.naive_convert_to_signal_type(
        [URLSignal], collab, fetched
    )
    assert set(converted[URLSignal]) == {
        "https://example.com/a",
        "https://example.com/b",
    }


def _update(reactions: t.List[t.Dict[str, str]]) -> t.Any:
    return ThreatUpdateJSON(
        {
            "id": "5",
            "should_delete": False,
            "indicator": "abc",
            "type": "HASH_MD5",
            "descriptors": {
                "data": [
                    {
                        "id": "10",
                        "owner": {"id": "1"},
                        "status": "MALICIOUS",
                        "tags": [],
                        "reactions": reactions,
                    }
                ]
            },
        }
    )


def _opinion_categories(
    reactions: t.List[t.Dict[str, str]],
) -> t.Dict[int, SignalOpinionCategory]:
    record = FBThreatExchangeIndicatorRecord.from_threatexchange_json(
        99, _update(reactions)
    )
    assert record is not None
    return {opinion.owner_app_id: opinion.category for opinion in record.opinions}


def test_non_malicious_reaction_is_negative_class() -> None:
    categories = _opinion_categories([{"key": "NON_MALICIOUS", "value": "2"}])
    assert categories[2] == SignalOpinionCategory.NEGATIVE_CLASS


def test_disagree_with_tags_reaction_is_negative_class() -> None:
    categories = _opinion_categories([{"key": "DISAGREE_WITH_TAGS", "value": "2"}])
    assert categories[2] == SignalOpinionCategory.NEGATIVE_CLASS


def test_helpful_reaction_still_wins_over_non_malicious() -> None:
    categories = _opinion_categories(
        [
            {"key": "HELPFUL", "value": "2"},
            {"key": "NON_MALICIOUS", "value": "2"},
        ]
    )
    assert categories[2] == SignalOpinionCategory.POSITIVE_CLASS


def test_tags_are_matched_whole() -> None:
    record = _record(1)
    record.opinions[0].tags = {"video"}
    assert _merge_record_for_signal_type(record, "media_type_video", None) is None

    record.opinions[0].tags = {"media_type_video"}
    assert _merge_record_for_signal_type(record, "media_type_video", None) == record


def test_convert_does_not_change_the_fetched_records() -> None:
    collab = FBThreatExchangeCollabConfig(name="FB", privacy_group=1)
    url = "https://example.com/a"
    fetched: t.Dict[t.Tuple[str, str], t.Optional[FBThreatExchangeIndicatorRecord]] = {
        ("URI", url): _record(1),
        ("RAW_URI", url): _record(2),
    }
    for _ in range(2):
        converted = FBThreatExchangeSignalExchangeAPI.naive_convert_to_signal_type(
            [URLSignal], collab, fetched
        )
        opinions = converted[URLSignal][url].opinions
        assert [o.owner_app_id for o in opinions] == [1, 2]
    assert [len(r.opinions) for r in fetched.values() if r] == [1, 1]
