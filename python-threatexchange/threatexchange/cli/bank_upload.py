# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Upload confirmed bank content to exchanges.

Content in the bank <NAME>-CONFIRMED is what to upload to the exchange <NAME>.
The exchange store keeps the state of each upload, and knows nothing about
banks. This connects the two: it adds bank content that the exchange store
doesn't have yet, then uploads what isn't done.
"""

from dataclasses import dataclass, field, fields
import itertools
import typing as t

from threatexchange.cli import bank_names
from threatexchange.cli.cli_config import CLISettings
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinion, SignalOpinionCategory
from threatexchange.exchanges.sharing import shares
from threatexchange.exchanges.write_api_mixins import ExchangeWithUpload, UploadOutcome
from threatexchange.storage.interfaces import (
    ExchangeUploads,
    SignalUpload,
    UploadState,
)

# ExchangeUploads.system for bank content. The system_id is the content id.
BANK_CONTENT_SYSTEM = "bank_content"

_DONE = (UploadState.UPLOADED, UploadState.UNSUPPORTED)

# Exchange name, signal (None if we couldn't make the exchange's client), error
TOnError = t.Callable[[str, t.Optional[SignalUpload], Exception], None]
# Exchange name, the signal that was sent, with its new state
TOnSent = t.Callable[[str, SignalUpload], None]

# Content id -> signal type name -> signal
_ContentSignals = t.Dict[int, t.Dict[str, str]]

_CONTENT_BATCH_SIZE = 1000


@dataclass
class UploadCounts:
    """How many signals of bank content items had each result"""

    uploaded: int = 0
    # The same exact signal was uploaded before, for something else
    already_uploaded: int = 0
    failed: int = 0
    # The exchange doesn't take it
    unsupported: int = 0
    # Upload sharing is off, or the exchange is disabled. Only for exchanges
    # that were asked for by name.
    held: int = 0

    def add(self, other: "UploadCounts") -> None:
        for f in fields(self):
            setattr(self, f.name, getattr(self, f.name) + getattr(other, f.name))

    def __str__(self) -> str:
        """The counts that aren't 0, or an empty string"""
        labels = {
            "uploaded": self.uploaded,
            "already uploaded": self.already_uploaded,
            "failed": self.failed,
            "unsupported": self.unsupported,
            "held (upload sharing is off or the exchange is disabled)": self.held,
        }
        return ", ".join(f"{n} {label}" for label, n in labels.items() if n)


@dataclass
class UploadReport:
    counts: t.Dict[str, UploadCounts] = field(default_factory=dict)  # by exchange

    def total(self) -> UploadCounts:
        ret = UploadCounts()
        for counts in self.counts.values():
            ret.add(counts)
        return ret

    def any_failed(self) -> bool:
        return any(c.failed for c in self.counts.values())

    def summary_lines(self) -> t.List[str]:
        """A line per exchange that had anything to upload"""
        return [f"{name} uploads: {c}" for name, c in self.counts.items() if str(c)]


def shares_uploads(settings: CLISettings, collab: CollaborationConfigBase) -> bool:
    """Whether an exchange is enabled and set to share uploads, and its API can."""
    api_cls = settings.exchanges.exchange_apis_get_installed().get(collab.api)
    return shares(collab, api_cls, "share_uploads")


def upload_pending(
    settings: CLISettings,
    *,
    exchanges: t.Optional[t.Collection[str]] = None,
    content_ids: t.Optional[t.Collection[int]] = None,
    on_error: t.Optional[TOnError] = None,
    on_sent: t.Optional[TOnSent] = None,
) -> UploadReport:
    """
    Upload confirmed bank content that wasn't uploaded yet.

    By default, that's for every exchange that shares uploads. If exchanges
    are given by name, those that don't share uploads only have what they
    would upload counted, as held. content_ids limits it to some content.

    Errors from exchanges are given to on_error and counted, not raised.
    Each signal the exchange took (or said it doesn't support) is given to
    on_sent.
    Errors from the stores are raised: uploading more without storing it
    would lose track of what the exchange has.
    """
    report = UploadReport()
    collabs = settings.exchanges.exchanges_get()
    if exchanges is None:
        exchanges = [n for n, c in collabs.items() if shares_uploads(settings, c)]
    if not exchanges:
        return report  # Without reading the banks
    confirmed = _get_confirmed_content(
        settings, [collabs[name] for name in exchanges], content_ids
    )
    for name in sorted(set(exchanges)):
        report.counts[name] = _upload_to_exchange(
            settings, collabs[name], confirmed[name], on_error, on_sent
        )
    return report


def _get_confirmed_content(
    settings: CLISettings,
    collabs: t.Iterable[CollaborationConfigBase],
    content_ids: t.Optional[t.Collection[int]],
) -> t.Dict[str, _ContentSignals]:
    """
    What's in the confirmed bank of each exchange, by exchange name.

    Only this is held in memory. The other banks, which include everything
    fetched, are read in batches. Leaves out signal types not installed.
    """
    installed = {s.get_name() for s in settings.get_all_signal_types()}
    exchange_by_bank = {bank_names.confirmed_bank_name(c): c.name for c in collabs}
    ret: t.Dict[str, _ContentSignals] = {n: {} for n in exchange_by_bank.values()}
    ids: t.Iterator[int]
    if content_ids is not None:
        ids = iter(sorted(set(content_ids)))
    else:
        # The signals of one content item are yielded together
        ids = (
            content_id
            for content_id, _ in itertools.groupby(
                settings.banks.bank_yield_content(), lambda i: i.bank_content_id
            )
        )
    while batch := list(itertools.islice(ids, _CONTENT_BATCH_SIZE)):
        confirmed = {
            c.id: exchange_by_bank[c.bank.name]
            for c in settings.banks.bank_content_get(batch)
            if c.bank.name in exchange_by_bank
        }
        if not confirmed:
            continue
        signals = settings.banks.bank_content_get_signals(confirmed)
        for content_id, by_type in signals.items():
            ret[confirmed[content_id]][content_id] = {
                name: val for name, val in by_type.items() if name in installed
            }
    return ret


def _upload_to_exchange(
    settings: CLISettings,
    collab: CollaborationConfigBase,
    content: _ContentSignals,
    on_error: t.Optional[TOnError],
    on_sent: t.Optional[TOnSent] = None,
) -> UploadCounts:
    counts = UploadCounts()
    if not content:
        return counts
    items, added = _get_unfinished(settings, collab.name, content)
    todo = [(i, s) for i in items for s in i.signals if s.state not in _DONE]
    if not shares_uploads(settings, collab):
        counts.held = len(todo)
        return counts
    if not todo:
        return counts
    # Before uploading anything, so an interruption loses track of nothing
    settings.exchanges.exchange_set_upload_state(added)

    # The result for each exact signal, so none is uploaded twice. Failures
    # of this run are added too, so each is only tried once.
    results = _get_done(settings, collab.name, {_key(s) for _, s in todo})
    client: t.Optional[ExchangeWithUpload[t.Any]] = None
    for n, (item, signal) in enumerate(todo):
        previous = results.get(_key(signal))
        if previous is not None:
            signal.state = previous.state
            signal.exchange_id = previous.exchange_id
            settings.exchanges.exchange_set_upload_state([item])
            if signal.state == UploadState.UPLOADED:
                counts.already_uploaded += 1
            else:
                _count(counts, signal)
            continue
        if client is None:
            try:
                client = _get_client(settings, collab)
            except Exception as e:
                # Nothing was sent, so what's left keeps its state
                counts.failed += len(todo) - n
                if on_error is not None:
                    on_error(collab.name, None, e)
                break
        # Stored before sending, so that however this is interrupted, we know
        # that the exchange may have it
        signal.state = UploadState.UPLOAD_ATTEMPTED
        settings.exchanges.exchange_set_upload_state([item])
        settings.commit()
        try:
            _submit(settings, client, signal)
        except Exception as e:
            if on_error is not None:
                on_error(collab.name, signal, e)
        else:
            settings.exchanges.exchange_set_upload_state([item])
            settings.commit()
            if on_sent is not None:
                on_sent(collab.name, signal)
        results[_key(signal)] = signal
        _count(counts, signal)
    return counts


def _key(signal: SignalUpload) -> t.Tuple[str, str]:
    return signal.signal_type, signal.signal_str


def _get_unfinished(
    settings: CLISettings, exchange_name: str, content: _ContentSignals
) -> t.Tuple[t.List[ExchangeUploads], t.List[ExchangeUploads]]:
    """
    The uploads of bank content that aren't done, in content id order.

    Signals not stored yet are added as pending. Also returns the uploads
    with any of those, which need to be stored.
    """
    unfinished: t.Dict[int, ExchangeUploads] = {}
    added: t.List[ExchangeUploads] = []
    not_stored = dict(content)

    def add(content_id: int, item: ExchangeUploads) -> None:
        known = {_key(s) for s in item.signals}
        new = [k for k in content[content_id].items() if k not in known]
        item.signals.extend(SignalUpload(*k) for k in new)
        if new:
            added.append(item)
        if any(s.state not in _DONE for s in item.signals):
            unfinished[content_id] = item

    for item in settings.exchanges.exchange_yield_upload_state(exchange_name):
        if item.system != BANK_CONTENT_SYSTEM:
            continue
        content_id = int(item.system_id)
        if not_stored.pop(content_id, None) is not None:
            add(content_id, item)
    for content_id in not_stored:
        add(
            content_id,
            ExchangeUploads(exchange_name, BANK_CONTENT_SYSTEM, str(content_id)),
        )
    return [unfinished[i] for i in sorted(unfinished)], added


def _get_done(
    settings: CLISettings, exchange_name: str, keys: t.Set[t.Tuple[str, str]]
) -> t.Dict[t.Tuple[str, str], SignalUpload]:
    """Which of these signals are done already, for any item of any system"""
    return {
        _key(signal): signal
        for item in settings.exchanges.exchange_yield_upload_state(exchange_name)
        for signal in item.signals
        if signal.state in _DONE and _key(signal) in keys
    }


def _submit(
    settings: CLISettings, client: ExchangeWithUpload[t.Any], signal: SignalUpload
) -> None:
    """Upload a signal, and set its new state"""
    result = client.submit_opinion(
        settings.get_signal_type(signal.signal_type),
        signal.signal_str,
        SignalOpinion(True, SignalOpinionCategory.POSITIVE_CLASS, set()),
    )
    if result.outcome == UploadOutcome.UPLOADED:
        signal.state = UploadState.UPLOADED
        signal.exchange_id = result.key
    else:
        signal.state = UploadState.UNSUPPORTED


def _count(counts: UploadCounts, signal: SignalUpload) -> None:
    if signal.state == UploadState.UPLOADED:
        counts.uploaded += 1
    elif signal.state == UploadState.UNSUPPORTED:
        counts.unsupported += 1
    else:
        counts.failed += 1


def _get_client(
    settings: CLISettings, collab: CollaborationConfigBase
) -> ExchangeWithUpload[t.Any]:
    client = settings.exchanges.exchange_get_client(collab)
    # Its class was checked by shares_uploads()
    assert isinstance(client, ExchangeWithUpload)
    return client
