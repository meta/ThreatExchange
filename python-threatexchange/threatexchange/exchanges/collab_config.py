# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Settings used to inform a SignalExchangeAPI what to fetch
"""

from dataclasses import dataclass, field


@dataclass
class CollaborationConfigBase:
    """
    Settings used to inform a SignalExchangeAPI what to fetch.

    Extend with any additional fields that you need to inform your API how
    and what to fetch.

    Management of persisting these is left to the specific platform
    (i.e. CLI or HMA).

    Every field but `name` is keyword-only, so subclasses can add fields
    without defaults directly.
    """

    name: str
    # Often a const for implementations, which pin it with
    # `api: str = field(init=False, default=...)`
    api: str = field(kw_only=True)
    # Whether to fetch/sync. Some implementations (like the CLI) may gate matching
    # to avoid waiting for an index rebuild to stop processing matches
    enabled: bool = field(default=True, kw_only=True)
    # Whether to tell the exchange when our content matches its signals. Only
    # APIs that are ExchangeWithMatchedOnPlatform can, and it's up to the
    # platform (i.e. CLI or HMA) to act on it.
    share_matched: bool = field(default=False, kw_only=True)
    # Whether to upload new signals for content we confirm and bank. Only APIs
    # that are ExchangeWithUpload can, and it's up to the platform (i.e. CLI or
    # HMA) to act on it.
    share_uploads: bool = field(default=False, kw_only=True)
    # Whether to send feedback on the exchange's signals after reviewing what
    # they matched: upvotes if it was what the exchange aims to find, downvotes
    # if it wasn't. Only APIs that are ExchangeWithReviewFeedback can, and it's
    # up to the platform (i.e. CLI or HMA) to act on it.
    # Two bools rather than one enum: some APIs can only take one of them, and
    # `tx config collab edit --json` can't read enums yet.
    share_upvotes: bool = field(default=False, kw_only=True)
    share_downvotes: bool = field(default=False, kw_only=True)
    # TODO - eventually re-merge these back into collab config, or allow them as
    #        mixins
    # # Only fetch and index these types
    # only_signal_types: t.Set[str]
    # # Don't fetch and index these types
    # not_signal_types: t.Set[str]
    # # Only use signals from these owners
    # only_owners: t.Set[int]
    # not_owners: t.Set[int]
    # # Only use signals with these tags
    # only_tags: t.Set[str]
    # not_tags: t.Set[str]


# Deprecated: the defaults it added are now on CollaborationConfigBase
CollaborationConfigWithDefaults = CollaborationConfigBase
