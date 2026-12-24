# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Building the legacy CLI indices, which `tx match` reads.

Deprecated, with CliIndexStore. The bank content indices are built in
DatasetSubcommandsImpl._rebuild_bank_indices.
"""

import logging
import sys
import typing as t

from threatexchange.cli.storage.deprecated.legacy_index_store import CliIndexStore
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.signal_type.signal_base import SignalType


def rebuild_legacy_index(
    index_store: CliIndexStore,
    s_type: t.Type[SignalType],
    signals: t.Mapping[str, t.Sequence[t.Tuple[str, FetchedSignalMetadata]]],
) -> None:
    """
    Replace the index of a type with one of these signals, or remove it if none.

    Each signal's payload is its (collab name, record) pairs.
    """
    if not signals:
        logging.info("No signals for %s", s_type.__name__)
        index_store.clear([s_type])
        return
    print(
        "Building index for",
        s_type.get_name(),
        f"with {len(signals)} signals...",
        file=sys.stderr,
    )
    index = s_type.get_index_cls().build(signals.items())
    index_store.store(s_type, index)
    print(f"Index for {s_type.get_name()} ready", file=sys.stderr)
