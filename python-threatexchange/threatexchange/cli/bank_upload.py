# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Upload confirmed bank content to exchanges.

There's no queue: content in <NAME>-CONFIRMED is what to upload to the
exchange <NAME>, and the bank store keeps which signals already were. A
failure isn't stored, so what failed is simply still pending.
"""

from dataclasses import dataclass, field, fields
import time
import typing as t

from threatexchange.cli.cli_config import CLISettings
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinion, SignalOpinionCategory
from threatexchange.exchanges.write_api_mixins import ExchangeWithUpload
from threatexchange.storage.interfaces import PendingUpload, UploadedSignal

TOnAttempt = t.Callable[[PendingUpload, t.Optional[BaseException]], None]


@dataclass
class UploadCounts:
    """How many signals of bank content items had each result"""

    uploaded: int = 0
    # The same exact signal was uploaded before, for other content
    already_uploaded: int = 0
    failed: int = 0
    # The exchange doesn't take signals of this type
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
    # One per failed try. Every item that needed what was tried counts as
    # failed, so there can be fewer errors than failures.
    errors: t.List[t.Tuple[PendingUpload, BaseException]] = field(default_factory=list)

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
    content_ids: t.Optional[t.Mapping[str, t.Collection[int]]] = None,
    on_attempt: t.Optional[TOnAttempt] = None,
) -> UploadReport:
    """
    Upload confirmed bank content that wasn't uploaded yet.

    By default, that's for every exchange that shares uploads. If exchanges
    are given by name, those that don't share uploads only have their pending
    uploads counted, as held.

    content_ids limits what's uploaded to some content, by exchange name. An
    exchange missing from it uploads nothing.

    on_attempt is called after each try to upload, with the error if it
    failed. Failing to create an exchange's client counts as one try.

    Upload errors are in the report, not raised. Errors from the bank store
    are raised: uploading more without storing it would upload it again later.
    """
    report = UploadReport()
    collabs = settings.exchanges.exchanges_get()
    if exchanges is None:
        names = [n for n, c in collabs.items() if shares_uploads(settings, c)]
    else:
        names = list(dict.fromkeys(exchanges))
    for name in sorted(names):
        ids = None if content_ids is None else content_ids.get(name, ())
        _upload_to_exchange(settings, collabs[name], ids, on_attempt, report)
    return report


def _upload_to_exchange(
    settings: CLISettings,
    collab: CollaborationConfigBase,
    content_ids: t.Optional[t.Collection[int]],
    on_attempt: t.Optional[TOnAttempt],
    report: UploadReport,
) -> None:
    counts = report.counts[collab.name] = UploadCounts()
    if content_ids is not None and not content_ids:
        return
    pending, uploaded = settings.banks.bank_get_uploads(collab.name, content_ids)
    if not shares_uploads(settings, collab):
        counts.held = len(pending)
        return

    def attempted(item: PendingUpload, error: t.Optional[Exception]) -> None:
        if error is not None:
            report.errors.append((item, error))
        if on_attempt is not None:
            on_attempt(item, error)

    client: t.Optional[ExchangeWithUpload] = None
    client_failed = False
    failed: t.Set[t.Tuple[str, str]] = set()  # Tried in this run
    for item in pending:
        key = (item.signal_type.get_name(), item.signal)
        previous = uploaded.get(key)
        if previous is not None:
            settings.banks.bank_mark_uploaded(item, previous)
            counts.already_uploaded += 1
            continue
        if client_failed or key in failed:
            counts.failed += 1
            continue
        if client is None:
            try:
                client = _get_client(settings, collab)
            except Exception as e:
                client_failed = True
                counts.failed += 1
                attempted(item, e)
                continue
        try:
            if not client.can_upload(item.signal_type):
                counts.unsupported += 1
                continue
            remote_id = client.submit_opinion(
                item.signal_type,
                item.signal,
                SignalOpinion(True, SignalOpinionCategory.POSITIVE_CLASS, set()),
            )
        except Exception as e:
            failed.add(key)
            counts.failed += 1
            attempted(item, e)
            continue
        uploaded[key] = UploadedSignal(int(time.time()), remote_id)
        settings.banks.bank_mark_uploaded(item, uploaded[key])
        counts.uploaded += 1
        attempted(item, None)


def _get_client(
    settings: CLISettings, collab: CollaborationConfigBase
) -> ExchangeWithUpload:
    client = settings.exchanges.exchange_get_client(collab)
    # Its class was checked by shares_uploads()
    assert isinstance(client, ExchangeWithUpload)
    return client
