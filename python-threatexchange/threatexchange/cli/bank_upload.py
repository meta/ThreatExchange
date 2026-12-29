# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Upload confirmed bank content to exchanges.

Content in the bank <NAME>-CONFIRMED is what to upload to the exchange <NAME>.
The exchange store keeps the state of each upload, and knows nothing about
banks. This connects the two: it adds bank content that the exchange store
doesn't have yet, then uploads what isn't done.
"""

from dataclasses import dataclass, field, fields
import typing as t

from threatexchange.cli import bank_names
from threatexchange.cli.cli_config import CLISettings
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinion, SignalOpinionCategory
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

# Bank name -> content id -> signal type name -> signal
_BankSignals = t.Dict[str, t.Dict[int, t.Dict[str, str]]]


@dataclass
class UploadCounts:
    """How many signals of bank content items had each result"""

    uploaded: int = 0
    # The same exact signal was uploaded before, for something else
    already_uploaded: int = 0
    failed: int = 0
    # The exchange doesn't take it
    unsupported: int = 0
    # Upload sharing is off. Only for exchanges that were asked for by name.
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
            "held (upload sharing is off)": self.held,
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
    """Whether an exchange is set to share uploads, and its API can."""
    api_cls = settings.exchanges.exchange_apis_get_installed().get(collab.api)
    return (
        collab.share_uploads
        and api_cls is not None
        and issubclass(api_cls, ExchangeWithUpload)
    )


def upload_pending(
    settings: CLISettings,
    *,
    exchanges: t.Optional[t.Collection[str]] = None,
    content_ids: t.Optional[t.Collection[int]] = None,
    on_error: t.Optional[TOnError] = None,
) -> UploadReport:
    """
    Upload confirmed bank content that wasn't uploaded yet.

    By default, that's for every exchange that shares uploads. If exchanges
    are given by name, those that don't share uploads only have what they
    would upload counted, as held. content_ids limits it to some content.

    Errors from exchanges are given to on_error and counted, not raised.
    Errors from the stores are raised: uploading more without storing it
    would lose track of what the exchange has.
    """
    report = UploadReport()
    collabs = settings.exchanges.exchanges_get()
    if exchanges is None:
        exchanges = [n for n, c in collabs.items() if shares_uploads(settings, c)]
    if not exchanges:
        return report  # Without reading the banks
    bank_signals = _get_bank_signals(settings, content_ids)
    for name in sorted(set(exchanges)):
        report.counts[name] = _upload_to_exchange(
            settings, collabs[name], bank_signals, on_error
        )
    return report


def _get_bank_signals(
    settings: CLISettings, content_ids: t.Optional[t.Collection[int]]
) -> _BankSignals:
    """The signals of bank content, leaving out types that aren't installed"""
    by_id: t.Dict[int, t.Dict[str, str]] = {}
    if content_ids is not None:
        by_id = settings.banks.bank_content_get_signals(content_ids)
    else:
        for item in settings.banks.bank_yield_content():
            signals = by_id.setdefault(item.bank_content_id, {})
            signals[item.signal_type_name] = item.signal_val
    installed = {s.get_name() for s in settings.get_all_signal_types()}
    ret: _BankSignals = {}
    for content in settings.banks.bank_content_get(sorted(by_id)):
        ret.setdefault(content.bank.name, {})[content.id] = {
            name: val for name, val in by_id[content.id].items() if name in installed
        }
    return ret


def _upload_to_exchange(
    settings: CLISettings,
    collab: CollaborationConfigBase,
    bank_signals: _BankSignals,
    on_error: t.Optional[TOnError],
) -> UploadCounts:
    counts = UploadCounts()
    content = bank_signals.get(bank_names.confirmed_bank_name(collab), {})
    if not content:
        return counts
    stored = settings.exchanges.exchange_get_uploads(collab.name)
    items, added = _add_bank_content(collab.name, content, stored)
    todo = [(i, s) for i in items for s in i.signals if s.state not in _DONE]
    if not shares_uploads(settings, collab):
        counts.held = len(todo)
        return counts
    # Before uploading anything, so an interruption loses track of nothing
    settings.exchanges.exchange_set_uploads(added)

    # The result for each exact signal, so none is uploaded twice: from any
    # system if it's done, and including failures of this run
    results = {
        (s.signal_type, s.signal_str): s
        for i in stored
        for s in i.signals
        if s.state in _DONE
    }
    client: t.Optional[ExchangeWithUpload[t.Any]] = None
    for n, (item, signal) in enumerate(todo):
        key = (signal.signal_type, signal.signal_str)
        previous = results.get(key)
        if previous is not None:
            signal.state = previous.state
            signal.exchange_id = previous.exchange_id
            settings.exchanges.exchange_set_uploads([item])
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
        # What's stored if this is interrupted: we can't know if it was sent
        signal.state = UploadState.FAILED_UPLOAD
        try:
            _submit(settings, client, signal)
        except Exception as e:
            if on_error is not None:
                on_error(collab.name, signal, e)
        finally:
            settings.exchanges.exchange_set_uploads([item])
        results[key] = signal
        _count(counts, signal)
    return counts


def _add_bank_content(
    exchange_name: str,
    content: t.Dict[int, t.Dict[str, str]],
    stored: t.Sequence[ExchangeUploads],
) -> t.Tuple[t.List[ExchangeUploads], t.List[ExchangeUploads]]:
    """
    The uploads of bank content, and which of them aren't fully stored yet.

    Signals not stored yet are added as pending.
    """
    by_id = {i.system_id: i for i in stored if i.system == BANK_CONTENT_SYSTEM}
    items = []
    changed = []
    for content_id, signals in content.items():
        item = by_id.get(str(content_id)) or ExchangeUploads(
            exchange_name, BANK_CONTENT_SYSTEM, str(content_id)
        )
        known = {(s.signal_type, s.signal_str) for s in item.signals}
        new = [SignalUpload(*key) for key in signals.items() if key not in known]
        item.signals.extend(new)
        items.append(item)
        if new:
            changed.append(item)
    return items, changed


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
