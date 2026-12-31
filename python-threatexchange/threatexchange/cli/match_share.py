# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Share matches with exchanges: our ON_PLATFORM opinions of their records.

`tx match` stores each match as an unsynced opinion of the record, then
sends it. `tx dataset share-sync` sends the ones that are still unsynced. An
opinion is marked synced only once the exchange accepts it, so nothing that
failed is lost.
"""

from dataclasses import dataclass, field, fields
import typing as t

from threatexchange.cli.cli_config import CLISettings
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.sharing import can_share, shares
from threatexchange.exchanges.write_api_mixins import (
    ExchangeRecordRef,
    ExchangeWithMatchedOnPlatform,
)
from threatexchange.storage.interfaces import UnsyncedOpinion

# Exchange name, the match (None if we couldn't make the exchange's client),
# error
TOnError = t.Callable[[str, t.Optional[UnsyncedOpinion], Exception], None]
# Exchange name, the match
TOnShared = t.Callable[[str, UnsyncedOpinion], None]


@dataclass
class MatchCounts:
    """How many matched records had each result"""

    shared: int = 0
    failed: int = 0
    # Match sharing is off, or the exchange is disabled. Only for exchanges
    # that were asked for by name.
    held: int = 0
    # The exchange's API can't take matches. Also only when asked for by name.
    unsupported: int = 0

    def add(self, other: "MatchCounts") -> None:
        for f in fields(self):
            setattr(self, f.name, getattr(self, f.name) + getattr(other, f.name))

    def __str__(self) -> str:
        """The counts that aren't 0, or an empty string"""
        labels = {
            "shared": self.shared,
            "failed": self.failed,
            "held (match sharing is off or the exchange is disabled)": self.held,
            "unsupported": self.unsupported,
        }
        return ", ".join(f"{n} {label}" for label, n in labels.items() if n)


@dataclass
class MatchReport:
    counts: t.Dict[str, MatchCounts] = field(default_factory=dict)  # by exchange

    def total(self) -> MatchCounts:
        ret = MatchCounts()
        for counts in self.counts.values():
            ret.add(counts)
        return ret

    def any_failed(self) -> bool:
        return any(c.failed for c in self.counts.values())

    def summary_lines(self) -> t.List[str]:
        """A line per exchange that had anything to share"""
        return [f"{name} matches: {c}" for name, c in self.counts.items() if str(c)]


def _get_api_cls(
    settings: CLISettings, collab: CollaborationConfigBase
) -> t.Optional[type]:
    return settings.exchanges.exchange_apis_get_installed().get(collab.api)


def shares_matches(settings: CLISettings, collab: CollaborationConfigBase) -> bool:
    """Whether an exchange is enabled and set to share matches, and its API can."""
    return shares(collab, _get_api_cls(settings, collab), "share_matched")


def share_matches(
    settings: CLISettings,
    collab: CollaborationConfigBase,
    matches: t.Iterable[UnsyncedOpinion],
    *,
    on_error: t.Optional[TOnError] = None,
    on_shared: t.Optional[TOnShared] = None,
) -> MatchCounts:
    """
    Send these matches to an exchange that shares matches (see shares_matches).

    Each is marked synced once it's sent. The client is only made if there's
    something to send. If it can't be made, every match fails, with one error.

    Errors from the exchange are given to on_error and counted, not raised.
    """
    counts = MatchCounts()
    client: t.Optional[ExchangeWithMatchedOnPlatform[t.Any, t.Any]] = None
    it = iter(matches)
    for match in it:
        if client is None:
            try:
                client = _get_client(settings, collab)
            except Exception as e:
                # Nothing can be sent without a client
                counts.failed += 1 + sum(1 for _ in it)
                if on_error is not None:
                    on_error(collab.name, None, e)
                break
        settings.commit()  # The match has to be stored before it's sent
        try:
            client.submit_matched(
                ExchangeRecordRef(match.key, match.value, match.signal_types)
            )
        except Exception as e:
            counts.failed += 1
            if on_error is not None:
                on_error(collab.name, match, e)
            continue
        settings.exchanges.exchange_mark_opinion_synced(
            collab.name, match.key, SignalOpinionCategory.ON_PLATFORM
        )
        settings.commit()
        counts.shared += 1
        if on_shared is not None:
            on_shared(collab.name, match)
    return counts


def share_pending_matches(
    settings: CLISettings,
    *,
    exchanges: t.Optional[t.Collection[str]] = None,
    on_error: t.Optional[TOnError] = None,
    on_shared: t.Optional[TOnShared] = None,
) -> MatchReport:
    """
    Send every match that isn't synced yet.

    By default, that's for every exchange that shares matches. If exchanges
    are given by name, the matches of those that don't share them are only
    counted, as held, or unsupported if the API can't take them.

    Labels (POSITIVE/NEGATIVE opinions) aren't sent or counted.
    """
    report = MatchReport()
    collabs = settings.exchanges.exchanges_get()
    if exchanges is None:
        exchanges = [n for n, c in collabs.items() if shares_matches(settings, c)]
    for name in sorted(set(exchanges)):
        collab = collabs[name]
        if collab.api not in settings.exchanges.exchange_apis_get_installed():
            continue  # Its records can't be read
        pending = (
            o
            for o in settings.exchanges.exchange_yield_unsynced_opinions(name)
            if o.opinion == SignalOpinionCategory.ON_PLATFORM
        )
        if shares_matches(settings, collab):
            counts = share_matches(
                settings, collab, pending, on_error=on_error, on_shared=on_shared
            )
        elif can_share(_get_api_cls(settings, collab), "share_matched"):
            counts = MatchCounts(held=sum(1 for _ in pending))
        else:
            counts = MatchCounts(unsupported=sum(1 for _ in pending))
        report.counts[name] = counts
    return report


def _get_client(
    settings: CLISettings, collab: CollaborationConfigBase
) -> ExchangeWithMatchedOnPlatform[t.Any, t.Any]:
    client = settings.exchanges.exchange_get_client(collab)
    # Its class was checked by shares_matches()
    assert isinstance(client, ExchangeWithMatchedOnPlatform)
    return client
