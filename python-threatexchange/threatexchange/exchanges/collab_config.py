# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Settings used to inform a SignalExchangeAPI what to fetch
"""

from dataclasses import dataclass


@dataclass
class CollaborationConfigBase:
    """
    Settings used to inform a SignalExchangeAPI what to fetch.

    Extend with any additional fields that you need to inform your API how
    and what to fetch.

    Management of persisting these is left to the specific platform
    (i.e. CLI or HMA).
    """

    name: str
    api: str  # Often a const for implementations
    # Whether to fetch/sync. Some implementations (like the CLI) may gate matching
    # to avoid waiting for an index rebuild to stop processing matches
    enabled: bool
    # Whether to tell the exchange when our content matches its signals. Only
    # APIs that are ExchangeWithMatchedOnPlatform can, and it's up to the
    # platform (i.e. CLI or HMA) to act on it.
    share_matched: bool = False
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


@dataclass
class CollaborationConfigWithDefaults(CollaborationConfigBase):
    """
    Helper to re-order arguments for defaults
    """

    api: str = ""
    enabled: bool = True
    # only_signal_types: t.Set[str] = field(default_factory=set)
    # not_signal_types: t.Set[str] = field(default_factory=set)
    # only_owners: t.Set[int] = field(default_factory=set)
    # not_owners: t.Set[int] = field(default_factory=set)
    # only_tags: t.Set[str] = field(default_factory=set)
    # not_tags: t.Set[str] = field(default_factory=set)
