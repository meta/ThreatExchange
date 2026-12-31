# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t

from threatexchange.exchanges.clients.fb_threatexchange.descriptor import (
    ThreatDescriptor,
)


def _descriptor(
    *,
    my_app_id: int,
    my_reactions: t.Optional[t.List[str]] = None,
    reactions: t.Optional[t.List[t.List[str]]] = None,
) -> ThreatDescriptor:
    td_json: t.Dict[str, t.Any] = {
        "id": "10",
        "owner": {"id": "1"},
        "status": "MALICIOUS",
        "tags": [],
        "added_on": "2023-01-01",
        "raw_indicator": "abc",
        "type": "HASH_MD5",
    }
    if my_reactions is not None:
        td_json["my_reactions"] = my_reactions
    if reactions is not None:
        td_json["reactions"] = reactions
    return ThreatDescriptor.from_te_json(my_app_id, td_json)


def test_my_non_malicious_reaction_is_false_positive() -> None:
    descriptor = _descriptor(my_app_id=2, my_reactions=["NON_MALICIOUS"])
    assert descriptor.tags == [ThreatDescriptor.FALSE_POSITIVE]


def test_my_disagree_with_tags_reaction_is_false_positive() -> None:
    descriptor = _descriptor(my_app_id=2, my_reactions=["DISAGREE_WITH_TAGS"])
    assert descriptor.tags == [ThreatDescriptor.FALSE_POSITIVE]


def test_others_non_malicious_reaction_is_disputed() -> None:
    descriptor = _descriptor(my_app_id=99, reactions=[["NON_MALICIOUS", "2"]])
    assert descriptor.tags == [ThreatDescriptor.DISPUTED]
