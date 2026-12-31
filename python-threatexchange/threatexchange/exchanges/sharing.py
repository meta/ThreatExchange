# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
What a collaboration shares with its exchange: the share_* settings on its
config, and whether its API is able to.
"""

import typing as t

from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.write_api_mixins import (
    ExchangeWithMatchedOnPlatform,
    ExchangeWithReviewFeedback,
    ExchangeWithUpload,
)

# The names of fields on CollaborationConfigBase
TShareSetting = t.Literal[
    "share_matched", "share_uploads", "share_upvotes", "share_downvotes"
]

# The mixin that an API needs for each setting
SHARE_SETTINGS: t.Mapping[TShareSetting, type] = {
    "share_matched": ExchangeWithMatchedOnPlatform,
    "share_uploads": ExchangeWithUpload,
    "share_upvotes": ExchangeWithReviewFeedback,
    "share_downvotes": ExchangeWithReviewFeedback,
}


def can_share(api_cls: t.Optional[type], setting: TShareSetting) -> bool:
    """Whether an API is able to share this. None is an API not installed."""
    return api_cls is not None and issubclass(api_cls, SHARE_SETTINGS[setting])


def shares(
    collab: CollaborationConfigBase,
    api_cls: t.Optional[type],
    setting: TShareSetting,
) -> bool:
    """Whether a collab is enabled and set to share this, and its API can."""
    is_on: bool = getattr(collab, setting)
    return collab.enabled and is_on and can_share(api_cls, setting)
