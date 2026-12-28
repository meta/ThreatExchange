# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Uploading bank content: upload_pending(), and `tx dataset share-sync`"""

from io import StringIO
from pathlib import Path
import typing as t
from unittest.mock import patch

import pytest

from threatexchange.cli.bank_upload import UploadCounts, upload_pending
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
    FakeSimpleUpdatesAPI,
    exchange_types,
)
from threatexchange.exchanges.write_api_mixins import ExchangeWithUpload
from threatexchange.interface_validation import (
    FunctionalityMapping,
    SignalExchangeAPIMapping,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import BankConfig, PendingUpload

Signals = t.Dict[t.Type[SignalType], str]


class FakeUploadAPI(FakeSimpleUpdatesAPI, ExchangeWithUpload):
    """Records calls on the class, since each client is a new instance"""

    # Reset by the settings fixture
    clients: t.ClassVar[int]
    client_error: t.ClassVar[t.Optional[Exception]]
    calls: t.ClassVar[t.List[t.Tuple[str, str]]]
    fail_signals: t.ClassVar[t.Dict[str, BaseException]]

    @classmethod
    def reset(cls) -> None:
        cls.clients = 0
        cls.client_error = None
        cls.calls = []
        cls.fail_signals = {}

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
    ) -> t.Optional[str]:
        assert opinion == SignalOpinion(
            True, SignalOpinionCategory.POSITIVE_CLASS, set()
        )
        self.calls.append((s_type.get_name(), signal))
        if signal in self.fail_signals:
            raise self.fail_signals[signal]
        return f"id-{len(self.calls)}"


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


def _pending(settings: CLISettings, name: str = "EX") -> t.List[t.Tuple[int, str]]:
    pending, _ = settings.banks.bank_get_uploads(name)
    return [(p.bank_content_id, p.signal_type.get_name()) for p in pending]


def _remote_ids(
    settings: CLISettings, name: str = "EX"
) -> t.Dict[t.Tuple[str, str], t.Optional[str]]:
    _, uploaded = settings.banks.bank_get_uploads(name)
    return {k: u.remote_id for k, u in uploaded.items()}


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
    a = _confirm(settings, {RawTextSignal: "a", VideoMD5Signal: "0" * 32})
    _confirm(settings, {RawTextSignal: "b"})

    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(uploaded=2, unsupported=1)}
    assert not report.any_failed()
    assert report.summary_lines() == ["EX uploads: 2 uploaded, 1 unsupported"]
    uploads = tmp_path / "signals.txt.uploads"
    assert uploads.read_text() == "raw_text a\nraw_text b\n"
    assert _remote_ids(settings) == {("raw_text", "a"): None, ("raw_text", "b"): None}
    # The type the file doesn't take is still pending
    assert _pending(settings) == [(a, "video_md5")]
    assert upload_pending(settings).counts == {"EX": UploadCounts(unsupported=1)}


def test_same_signal_is_uploaded_once(settings: CLISettings) -> None:
    _add_fake(settings)
    _confirm(settings, {RawTextSignal: "same"})
    _confirm(settings, {RawTextSignal: "same"})
    # The same string of another type is another signal
    _confirm(settings, {URLSignal: "same"})
    attempts: t.List[t.Tuple[PendingUpload, t.Optional[BaseException]]] = []

    report = upload_pending(settings, on_attempt=lambda *a: attempts.append(a))
    assert report.counts == {"EX": UploadCounts(uploaded=2, already_uploaded=1)}
    assert FakeUploadAPI.calls == [("raw_text", "same"), ("url", "same")]
    assert [(i.bank_content_id, e) for i, e in attempts] == [(1, None), (3, None)]

    # Also in a later run, which needs no client
    later = _confirm(settings, {RawTextSignal: "same"})
    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(already_uploaded=1)}
    assert len(FakeUploadAPI.calls) == 2
    assert FakeUploadAPI.clients == 1
    assert _pending(settings) == []

    # The copies have the first one's id, even once it's gone
    settings.banks.bank_remove_content("EX-CONFIRMED", 1)
    settings.banks.bank_remove_content("EX-CONFIRMED", 2)
    assert later == 4
    assert _remote_ids(settings) == {
        ("raw_text", "same"): "id-1",
        ("url", "same"): "id-2",
    }


def test_failures_stay_pending_and_are_retried(settings: CLISettings) -> None:
    _add_fake(settings)
    first = _confirm(settings, {RawTextSignal: "bad", URLSignal: "good"})
    second = _confirm(settings, {RawTextSignal: "bad"})
    error = RuntimeError("nope")
    FakeUploadAPI.fail_signals = {"bad": error}

    report = upload_pending(settings)
    # Tried once, but both items failed
    assert report.counts == {"EX": UploadCounts(uploaded=1, failed=2)}
    assert report.any_failed()
    assert [(i.bank_content_id, e) for i, e in report.errors] == [(first, error)]
    assert FakeUploadAPI.calls == [("raw_text", "bad"), ("url", "good")]
    assert _pending(settings) == [(first, "raw_text"), (second, "raw_text")]

    FakeUploadAPI.fail_signals = {}
    FakeUploadAPI.calls.clear()
    report = upload_pending(settings)
    assert report.counts == {"EX": UploadCounts(uploaded=1, already_uploaded=1)}
    assert FakeUploadAPI.calls == [("raw_text", "bad")]
    assert _pending(settings) == []


def test_interrupt_keeps_what_was_uploaded(settings: CLISettings) -> None:
    _add_fake(settings)
    _confirm(settings, {RawTextSignal: "a"})
    b = _confirm(settings, {RawTextSignal: "b"})
    FakeUploadAPI.fail_signals = {"b": KeyboardInterrupt()}
    with pytest.raises(KeyboardInterrupt):
        upload_pending(settings)
    assert _pending(settings) == [(b, "raw_text")]


def test_client_failure_fails_every_item(settings: CLISettings) -> None:
    _add_fake(settings)
    _add_fake(settings, "EMPTY")
    _confirm(settings, {RawTextSignal: "a", URLSignal: "a"})
    _confirm(settings, {RawTextSignal: "b"})
    FakeUploadAPI.client_error = ValueError("no credentials")

    report = upload_pending(settings)
    # No client is made for an exchange with nothing to upload
    assert FakeUploadAPI.clients == 1
    assert report.counts == {"EX": UploadCounts(failed=3), "EMPTY": UploadCounts()}
    assert report.summary_lines() == ["EX uploads: 3 failed"]
    assert [e for _, e in report.errors] == [FakeUploadAPI.client_error]
    assert len(_pending(settings)) == 3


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


def test_limit_to_exchanges_and_content(settings: CLISettings) -> None:
    _add_fake(settings, "A")
    _add_fake(settings, "B")
    a1 = _confirm(settings, {RawTextSignal: "a1"}, "A")
    a2 = _confirm(settings, {RawTextSignal: "a2"}, "A")
    b = _confirm(settings, {RawTextSignal: "b"}, "B")

    report = upload_pending(settings, content_ids={"A": [a2]})
    assert report.total() == UploadCounts(uploaded=1)
    assert _pending(settings, "A") == [(a1, "raw_text")]
    assert _pending(settings, "B") == [(b, "raw_text")]

    assert upload_pending(settings, exchanges=["B"]).counts == {
        "B": UploadCounts(uploaded=1)
    }
    assert _pending(settings, "A") == [(a1, "raw_text")]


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

    te_cli.assert_cli_output(("dataset", "share-sync"), "Nothing to share")
    te_cli.assert_cli_output(
        ("dataset", "share-sync", "--exchange", "EX"),
        [
            "EX uploads: 300 held (upload sharing is off)",
            "Total: 300 held (upload sharing is off)",
        ],
    )
    uploads = tmp_path / "signals.txt.uploads"
    assert not uploads.exists()

    te_cli.cli_call(*edit, "EX", f"--file={file}", "--share-uploads")
    te_cli.assert_cli_output(
        ("dataset", "share-sync"),
        ["EX uploads: 300 uploaded", "Total: 300 uploaded"],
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
        "Total: 2 uploaded, 1 failed\n"
    )
    assert error is not None and error.returncode == 1
    assert "tx dataset share-sync" in str(error)
    assert capsys.readouterr().err == (
        "A: failed to upload raw_text bad: RuntimeError: nope\n"
    )

    FakeUploadAPI.fail_signals = {}
    assert _run(settings) == ("A uploads: 1 uploaded\nTotal: 1 uploaded\n", None)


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
    assert out.splitlines()[-1] == "Total: 2 uploaded"
    assert FakeUploadAPI.calls == [("raw_text", "A"), ("raw_text", "B")]


def test_share_sync_unknown_exchange(
    settings: CLISettings, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        _run(settings, "--exchange", "NOPE")
    assert exc.value.code == 2
    assert "No such exchange 'NOPE'" in capsys.readouterr().err
