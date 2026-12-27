# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Demo mode: what the CLI does before any collaboration is configured.

Commands that need a collaboration (fetch, match, dataset) configure the
sample one, which serves fake data from StaticSampleSignalExchangeAPI.
It's stored like any other collaboration. Creating a real one first deletes
it, along with everything fetched and labeled for it.
"""

from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.impl.static_sample import StaticSampleSignalExchangeAPI

DEMO_COLLAB_NAME = "SAMPLE_SIGNALS"


def make_demo_collab() -> CollaborationConfigBase:
    return CollaborationConfigBase(
        DEMO_COLLAB_NAME, api=StaticSampleSignalExchangeAPI.get_name(), enabled=True
    )


def is_demo_collab(collab: CollaborationConfigBase) -> bool:
    return (
        collab.name == DEMO_COLLAB_NAME
        and collab.api == StaticSampleSignalExchangeAPI.get_name()
    )
