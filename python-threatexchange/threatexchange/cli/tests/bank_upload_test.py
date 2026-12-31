# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Uploading bank content: upload_pending(), and `tx dataset share-sync`"""

from io import StringIO
from pathlib import Path
import typing as t
from unittest.mock import patch

import pytest

from threatexchange.cli.bank_upload import (
    BANK_CONTENT_SYSTEM,
    UploadCounts,
    upload_pending,
)
from threatexchange.cli.cli_config import CLiConfig, CLISettings, CliState
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.main import _get_settings, execute_command, get_argparse
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinion, SignalOpinionCategory
from threatexchange.exchanges.impl.file_api import (
    FileCollaborationConfig,
    LocalFileSignalExchangeAPI,
)
from threatexchange.exchanges.tests.fake_exchange import (
    FakeCheckpoint,
    FakeSignalMetadata,
    FakeSimpleUpdatesAPI,
    exchange_types,
)
from threatexchange.exchanges.write_api_mixins import (
    ExchangeWithUpload,
    UploadOutcome,
    UploadResult,
)
from threatexchange.interface_validation import (
    FunctionalityMapping,
    SignalExchangeAPIMapping,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import (
    BankConfig,
    ExchangeUploads,
    SignalUpload,
    UploadState,
)

Signals = t.Dict[t.Type[SignalType], str]


class FakeUploadAPI(FakeSimpleUpdatesAPI, ExchangeWithUpload[t.Tuple[str, str]]):
    """Records calls on the class, since each client is a new instance"""

    # Reset by the settings fixture
    clients: t.ClassVar[int]
    client_error: t.ClassVar[t.Optional[Exception]]
    calls: t.ClassVar[t.List[t.Tuple[str, str]]]
    fail_signals: t.ClassVar[t.Dict[str, BaseException]]
    unsupported: t.ClassVar[t.Dict[str, UploadOutcome]]
    on_submit: t.ClassVar[t.Optional[t.Callable[[], None]]]

    @classmethod
    def reset(cls) -> None:
        cls.clients = 0
        cls.client_error = None
        cls.calls = []
        cls.fail_signals = {}
        cls.unsupported = {}
        cls.on_submit = None

    @classmethod
    def get_name(cls) -> str:
        return "fake_upload"

    @classmethod
    def for_collab(cls, collab: CollaborationConfigBase) -> "FakeUploadAPI":
        cls.clients += 1
        if cls.client_error is not None:
            raise cls.client_error
        return cls()

    def submit_opinion(
        self, s_type: t.Type[SignalType], signal: str, opinion: SignalOpinion
    ) -> UploadResult[t.Tuple[str, str]]:
        assert opinion == SignalOpinion(
            True, SignalOpinionCategory.POSITIVE_CLASS, set()
        )
        self.calls.append((s_type.get_name(), signal))
        # Through the class, so that it isn't bound as a method
        on_submit = type(self).on_submit
        if on_submit is not None:
            on_submit()
        if signal in self.fail_signals:
            raise self.fail_signals[signal]
        if signal in self.unsupported:
            return UploadResult(self.unsupported[signal])
        return UploadResult(UploadOutcome.UPLOADED, ("fake", str(len(self.calls))))


@pytest.fixture
def settings(tmp_path: Path) -> CLISettings:
    FakeUploadAPI.reset()
    original, _ = _get_settings(CLiConfig(), tmp_path)
    apis = exchange_types(*original.apis, FakeUploadAPI, FakeSimpleUpdatesAPI)
    return CLISettings(
        FunctionalityMapping(
            original._mapping.signal_and_content, SignalExchangeAPIMapping(apis)
        ),
        CliState(list(apis), tmp_path, signal_types=original.get_all_signal_types()),
    )


def _add_collab(settings: CLISettings, collab: CollaborationConfigBase) -> None:
    settings.exchanges.exchange_update(collab, create=True)
    settings.banks.bank_update(BankConfig(f"{collab.name}-CONFIRMED", 1.0), create=True)


def _add_fake(settings: CLISettings, name: str = "EX", share: bool = True) -> None:
    _add_collab(
        settings,
        CollaborationConfigBase(
            name, api=FakeUploadAPI.get_name(), share_uploads=share
        ),
    )


def _confirm(settings: CLISettings, signals: Signals, name: str = "EX") -> int:
    return settings.banks.bank_add_content(f"{name}-CONFIRMED", signals)


def _uploads(
    settings: CLISettings, name: str = "EX"
) -> t.Dict[t.Tuple[int, str], SignalUpload]:
    """The stored uploads, by bank content id and signal type name"""
    ret = {}
    for item in settings.exchanges.exchange_yield_upload_state(name):
        assert item.exchange_name == name
        assert item.system == BANK_CONTENT_SYSTEM
        for signal in item.signals:
            ret[int(item.system_id), signal.signal_type] = signal
    return ret


def _uploaded(signal_type: str, signal: str, exchange_id: t.Any) -> SignalUpload:
    return SignalUpload(signal_type, signal, UploadState.UPLOADED, exchange_id)


def test_disabled_exchange_holds_uploads(settings: CLISettings) -> None:
    _add_fake(settings)
    collab = settings.exchanges.exchange_get("EX")
    assert collab is not None
    collab.enabled = False
    settings.exchanges.exchange_update(collab)
    _confirm(settings, {RawTextSignal: "a"})

    assert upload_pending(settings).counts == {}
    report = upload_pending(settings, exchanges=["EX"])
    assert report.counts == {"EX": UploadCounts(held=1)}
    assert FakeUploadAPI.clients == 0

    collab.enabled = True
    settings.exchanges.exchange_update(collab)
    assert upload_pending(settings).counts == {"EX": UploadCounts(uploaded=1)}


def test_uploads_to_local_file(settings: CLISettings, tmp_path: Path) -> None:
    file = tmp_path / "signals.txt"
    _add_collab(
        settings,
        FileCollaborationConfig(
            "EX",
            api=LocalFileSignalExchangeAPI.get_name(),
            filename=str(file),
            signal_type="raw_text",
            share_uploads=True,
        ),
    )
    md5 = "0" * 32
    a = _confirm(settings, {RawTextSignal: "a", VideoMD5Signal: md5})
    b = _confirm(settings, {RawTextSignal: "b"})

    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(uploaded=2, unsupported=1)}
    assert not report.any_failed()
    assert report.summary_lines() == ["EX uploads: 2 uploaded, 1 unsupported"]
    uploads = tmp_path / "signals.txt.uploads"
    assert uploads.read_text() == "raw_text a\nraw_text b\n"
    assert _uploads(settings) == {
        (a, "raw_text"): _uploaded("raw_text", "a", ("raw_text", "a")),
        (a, "video_md5"): SignalUpload("video_md5", md5, UploadState.UNSUPPORTED),
        (b, "raw_text"): _uploaded("raw_text", "b", ("raw_text", "b")),
    }
    # What isn't supported isn't tried again
    assert upload_pending(settings).counts == {"EX": UploadCounts()}


@pytest.mark.parametrize(
    "outcome",
    [UploadOutcome.UNSUPPORTED_BY_API, UploadOutcome.UNSUPPORTED_BY_CONFIG],
)
def test_unsupported_is_tried_once(
    settings: CLISettings, outcome: UploadOutcome
) -> None:
    _add_fake(settings)
    FakeUploadAPI.unsupported = {"a": outcome}
    _confirm(settings, {RawTextSignal: "a"})
    _confirm(settings, {RawTextSignal: "a"})
    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(unsupported=2)}
    assert not report.any_failed()
    assert {s.state for s in _uploads(settings).values()} == {UploadState.UNSUPPORTED}
    upload_pending(settings)
    assert FakeUploadAPI.calls == [("raw_text", "a")]


def test_same_signal_is_uploaded_once(settings: CLISettings) -> None:
    _add_fake(settings)
    _confirm(settings, {RawTextSignal: "same"})
    _confirm(settings, {RawTextSignal: "same"})
    # The same string of another type is another signal
    _confirm(settings, {URLSignal: "same"})

    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(uploaded=2, already_uploaded=1)}
    assert FakeUploadAPI.calls == [("raw_text", "same"), ("url", "same")]
    text = _uploaded("raw_text", "same", ("fake", "1"))
    expected = {
        (1, "raw_text"): text,
        (2, "raw_text"): text,
        (3, "url"): _uploaded("url", "same", ("fake", "2")),
    }
    assert _uploads(settings) == expected

    # Removing the content keeps what we need to take the upload back, and
    # banking it again doesn't upload it again
    for content_id in (1, 2):
        settings.banks.bank_remove_content("EX-CONFIRMED", content_id)
    assert _uploads(settings) == expected
    later = _confirm(settings, {RawTextSignal: "same"})
    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(already_uploaded=1)}
    assert len(FakeUploadAPI.calls) == 2
    assert FakeUploadAPI.clients == 1
    assert _uploads(settings) == {**expected, (later, "raw_text"): text}


def test_other_systems_uploads(settings: CLISettings) -> None:
    _add_fake(settings)
    content_id = _confirm(settings, {RawTextSignal: "a"})
    # The same id in another system is another item
    other = ExchangeUploads(
        "EX",
        "other",
        str(content_id),
        [_uploaded("raw_text", "a", "other id"), SignalUpload("raw_text", "b")],
    )
    settings.exchanges.exchange_set_upload_state([other])

    # They're used to avoid uploading the same signal again, and left alone
    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(already_uploaded=1)}
    assert FakeUploadAPI.calls == []
    uploads = {
        i.system: i for i in settings.exchanges.exchange_yield_upload_state("EX")
    }
    assert uploads == {
        "other": other,
        BANK_CONTENT_SYSTEM: ExchangeUploads(
            "EX",
            BANK_CONTENT_SYSTEM,
            str(content_id),
            [_uploaded("raw_text", "a", "other id")],
        ),
    }


def test_failures_are_stored_and_retried(settings: CLISettings) -> None:
    _add_fake(settings)
    first = _confirm(settings, {RawTextSignal: "bad", URLSignal: "good"})
    second = _confirm(settings, {RawTextSignal: "bad"})
    error = RuntimeError("nope")
    FakeUploadAPI.fail_signals = {"bad": error}
    errors: t.List[t.Any] = []

    report = upload_pending(settings, on_error=lambda *a: errors.append(a))
    # Tried once, but both items failed
    assert report.counts == {"EX": UploadCounts(uploaded=1, failed=2)}
    assert report.any_failed()
    failed = SignalUpload("raw_text", "bad", UploadState.UPLOAD_ATTEMPTED)
    assert errors == [("EX", failed, error)]
    assert FakeUploadAPI.calls == [("raw_text", "bad"), ("url", "good")]
    uploads = _uploads(settings)
    assert uploads[first, "raw_text"] == uploads[second, "raw_text"] == failed
    assert uploads[first, "url"].state == UploadState.UPLOADED

    FakeUploadAPI.fail_signals = {}
    FakeUploadAPI.calls.clear()
    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(uploaded=1, already_uploaded=1)}
    assert FakeUploadAPI.calls == [("raw_text", "bad")]
    assert {s.state for s in _uploads(settings).values()} == {UploadState.UPLOADED}


def test_interruption(settings: CLISettings) -> None:
    _add_fake(settings)
    for text in ("a", "b", "c"):
        _confirm(settings, {RawTextSignal: text})
    FakeUploadAPI.fail_signals = {"b": KeyboardInterrupt()}
    with pytest.raises(KeyboardInterrupt):
        upload_pending(settings)
    assert [s.state for _, s in sorted(_uploads(settings).items())] == [
        UploadState.UPLOADED,
        UploadState.UPLOAD_ATTEMPTED,  # It may have been sent
        UploadState.PENDING,
    ]


def test_attempt_is_stored_before_uploading(settings: CLISettings) -> None:
    _add_fake(settings)
    content_id = _confirm(settings, {RawTextSignal: "a"})
    during: t.List[t.Any] = []
    FakeUploadAPI.on_submit = lambda: during.append(_uploads(settings))
    upload_pending(settings)
    assert during == [
        {
            (content_id, "raw_text"): SignalUpload(
                "raw_text", "a", UploadState.UPLOAD_ATTEMPTED
            )
        }
    ]
    assert _uploads(settings)[content_id, "raw_text"].state == UploadState.UPLOADED


def test_client_failure_fails_every_item(settings: CLISettings) -> None:
    _add_fake(settings)
    _add_fake(settings, "EMPTY")
    _confirm(settings, {RawTextSignal: "a", URLSignal: "a"})
    _confirm(settings, {RawTextSignal: "b"})
    FakeUploadAPI.client_error = ValueError("no credentials")
    errors: t.List[t.Any] = []

    report = upload_pending(settings, on_error=lambda *a: errors.append(a))
    # No client is made for an exchange with nothing to upload
    assert FakeUploadAPI.clients == 1
    assert report.counts == {"EX": UploadCounts(failed=3), "EMPTY": UploadCounts()}
    assert report.summary_lines() == ["EX uploads: 3 failed"]
    assert errors == [("EX", None, FakeUploadAPI.client_error)]
    # Nothing was sent, so the exchange can't have any of it
    uploads = _uploads(settings)
    assert len(uploads) == 3
    assert {s.state for s in uploads.values()} == {UploadState.PENDING}


def test_only_uploads_when_sharing(settings: CLISettings) -> None:
    _add_fake(settings, "OFF", share=False)
    # Set, but the API can't upload
    _add_collab(
        settings,
        CollaborationConfigBase(
            "UNABLE", api=FakeSimpleUpdatesAPI.get_name(), share_uploads=True
        ),
    )
    for name in ("OFF", "UNABLE"):
        _confirm(settings, {RawTextSignal: "a"}, name)

    assert upload_pending(settings).counts == {}
    report = upload_pending(settings, exchanges=["OFF", "UNABLE"])
    assert report.counts == {
        "OFF": UploadCounts(held=1),
        "UNABLE": UploadCounts(held=1),
    }
    assert not report.any_failed()
    assert FakeUploadAPI.clients == 0
    assert _uploads(settings, "OFF") == {}


def test_only_uploads_the_confirmed_bank(settings: CLISettings) -> None:
    _add_fake(settings)
    for bank in ("EX-IGNORE", "OTHER"):
        settings.banks.bank_update(BankConfig(bank, 1.0), create=True)
        settings.banks.bank_add_content(bank, {RawTextSignal: bank})
    collab = settings.exchanges.exchange_get("EX")
    assert collab is not None
    settings.exchanges.exchange_commit_fetch(
        collab, None, {("raw_text", "fetched"): FakeSignalMetadata()}, FakeCheckpoint()
    )
    assert "fetched" in {i.signal_val for i in settings.banks.bank_yield_content()}
    assert upload_pending(settings).counts == {"EX": UploadCounts()}
    assert _uploads(settings) == {}


def test_limit_to_exchanges_and_content(settings: CLISettings) -> None:
    _add_fake(settings, "A")
    _add_fake(settings, "B")
    _confirm(settings, {RawTextSignal: "a1"}, "A")
    a2 = _confirm(settings, {RawTextSignal: "a2"}, "A")
    _confirm(settings, {RawTextSignal: "b"}, "B")

    report = upload_pending(settings, content_ids=[a2])
    assert report.total() == UploadCounts(uploaded=1)
    report = upload_pending(settings, exchanges=["B"])
    assert report.counts == {"B": UploadCounts(uploaded=1)}
    assert FakeUploadAPI.calls == [("raw_text", "a2"), ("raw_text", "b")]


# tx dataset share-sync


def _run(settings: CLISettings, *args: str) -> t.Tuple[str, t.Optional[CommandError]]:
    """The stdout and error of a share-sync, with the real argument parser"""
    ns = get_argparse(settings).parse_args(["dataset", "share-sync", *args])
    with patch("sys.stdout", new=StringIO()) as out:
        try:
            execute_command(settings, ns)
        except CommandError as e:
            return out.getvalue(), e
    return out.getvalue(), None


def test_share_sync_uploads_whole_bank_once_turned_on(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path
) -> None:
    file = tmp_path / "signals.txt"
    file.write_text("raw_text fetched\n")
    edit = ("config", "collab", "edit", "local_file")
    te_cli.cli_call(*edit, "-C", "EX", f"--file={file}")
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    settings.banks.bank_update(BankConfig("EX-CONFIRMED", 1.0), create=True)
    for i in range(300):
        _confirm(settings, {RawTextSignal: f"text {i}"})
    settings.commit()

    te_cli.assert_cli_output(("dataset", "share-sync"), "Nothing to share")
    te_cli.assert_cli_output(
        ("dataset", "share-sync", "--exchange", "EX"),
        [
            "EX uploads: 300 held (upload sharing is off or the exchange is disabled)",
            "Total uploads: 300 held (upload sharing is off or the exchange is disabled)",
        ],
    )
    uploads = tmp_path / "signals.txt.uploads"
    assert not uploads.exists()

    te_cli.cli_call(*edit, "EX", f"--file={file}", "--share-uploads")
    te_cli.assert_cli_output(
        ("dataset", "share-sync"),
        ["EX uploads: 300 uploaded", "Total uploads: 300 uploaded"],
    )
    expected = [f"raw_text text {i}" for i in range(300)]
    assert uploads.read_text().splitlines() == expected

    te_cli.assert_cli_output(("dataset", "share-sync"), "Nothing to share")
    assert uploads.read_text().splitlines() == expected


def test_share_sync_failure(
    settings: CLISettings, capsys: pytest.CaptureFixture[str]
) -> None:
    _add_fake(settings, "A")
    _add_fake(settings, "B")
    for name in ("A", "B"):
        _confirm(settings, {RawTextSignal: "good"}, name)
    _confirm(settings, {RawTextSignal: "bad"}, "A")
    FakeUploadAPI.fail_signals = {"bad": RuntimeError("nope")}

    out, error = _run(settings)
    assert out == (
        "A uploads: 1 uploaded, 1 failed\n"
        "B uploads: 1 uploaded\n"
        "Total uploads: 2 uploaded, 1 failed\n"
    )
    assert error is not None and error.returncode == 1
    assert "tx dataset share-sync" in str(error)
    assert capsys.readouterr().err == (
        "A: failed to upload raw_text bad: RuntimeError: nope\n"
    )

    FakeUploadAPI.fail_signals = {}
    assert _run(settings) == (
        "A uploads: 1 uploaded\nTotal uploads: 1 uploaded\n",
        None,
    )


@pytest.mark.parametrize(
    "args", [("--exchange", "A", "B"), ("--exchange", "A", "-e", "B")]
)
def test_share_sync_exchange_filter(
    settings: CLISettings, args: t.Tuple[str, ...]
) -> None:
    for name in ("A", "B", "C"):
        _add_fake(settings, name)
        _confirm(settings, {RawTextSignal: name}, name)
    out, error = _run(settings, *args)
    assert error is None
    assert out.splitlines()[-1] == "Total uploads: 2 uploaded"
    assert FakeUploadAPI.calls == [("raw_text", "A"), ("raw_text", "B")]


def test_share_sync_unknown_exchange(
    settings: CLISettings, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        _run(settings, "--exchange", "NOPE")
    assert exc.value.code == 2
    assert "No such exchange 'NOPE'" in capsys.readouterr().err
