# Copyright (c) Meta Platforms, Inc. and affiliates.

import csv
import typing as t
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest

from threatexchange.classifier.signal_type_match import SignalTypeMatchClassifier
from threatexchange.cli import dataset_cmd
from threatexchange.cli.cli_config import CLiConfig, CLISettings, CliState
from threatexchange.cli.dataset.selection import DatasetSubcommandsImpl
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.main import (
    _get_settings,
    execute_command,
    get_argparse,
    inner_main,
)
from threatexchange.cli.storage.tests.store_test_helper import open_history_store
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.content_type.text import TextContent
from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.tests.fake_exchange import (
    FakeCheckpoint,
    FakeSignalMetadata,
    FakeSimpleUpdatesAPI,
    SignalOpinionWithOwner,
    exchange_types,
)
from threatexchange.interface_validation import (
    FunctionalityMapping,
    SignalExchangeAPIMapping,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import BankConfig, SignalQueryHistoryRecord

SPECIAL_SIGNAL = 'https://example.invalid/a,"quoted"\n雪'
SECOND_COLLAB = "Second,\n雪"


def run(settings: CLISettings, *args: str) -> str:
    """Use the real parser and constructor dispatch, with only private state."""
    namespace = get_argparse(settings).parse_args(["dataset", *args])
    with patch("sys.stdout", new=StringIO(newline=None)) as out:
        execute_command(settings, namespace)
        return out.getvalue()


def test_history_prints_newest_first_and_respects_limit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    inner_main(["dataset", "history"], tmp_path)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "No history." in captured.err

    store = open_history_store(tmp_path)
    records = [SignalQueryHistoryRecord("file", f"{i}.jpg", {}) for i in range(3)]
    for record in records:
        store.append(record)

    inner_main(["dataset", "history", "-n", "2"], tmp_path)
    assert capsys.readouterr().out.splitlines() == [
        str(records[-1]),
        str(records[-2]),
    ]
    inner_main(["dataset", "history", f"m{records[0].id}"], tmp_path)
    assert capsys.readouterr().out == f"{records[0].pretty_str()}\n"


def metadata(*tags: str) -> FakeSignalMetadata:
    return FakeSignalMetadata(
        [
            SignalOpinionWithOwner(
                category=SignalOpinionCategory.NEGATIVE_CLASS,
                tags={"negative"},
                owner_id=1,
            ),
            SignalOpinionWithOwner(
                category=SignalOpinionCategory.POSITIVE_CLASS,
                tags=set(tags),
                owner_id=2,
            ),
        ]
    )


@pytest.fixture
def selected_data(tmp_path: Path) -> CLISettings:
    original, _ = _get_settings(CLiConfig(), tmp_path)
    apis = exchange_types(*original.apis, FakeSimpleUpdatesAPI)
    # With signal types, so fetched records get bank content
    state = CliState(list(apis), tmp_path, signal_types=original.get_all_signal_types())
    settings = CLISettings(
        FunctionalityMapping(
            original._mapping.signal_and_content,
            SignalExchangeAPIMapping(apis),
        ),
        state,
    )
    for name, enabled, updates in [
        (
            "First",
            True,
            {
                ("url", SPECIAL_SIGNAL): metadata("alpha", "comma,tag"),
                ("raw_text", "first text"): metadata("alpha"),
            },
        ),
        (
            SECOND_COLLAB,
            True,
            {
                ("url", SPECIAL_SIGNAL): metadata("beta"),
                ("raw_text", "second text"): metadata("beta"),
            },
        ),
        ("disabled", False, {("url", "disabled signal"): metadata("alpha")}),
    ]:
        collab = FakeSimpleUpdatesAPI.make_collab(name, enabled)
        settings.exchanges.exchange_update(collab, create=True)
        settings.exchanges.exchange_commit_fetch(
            collab, None, dict(updates), FakeCheckpoint(123)
        )
    return settings


@pytest.mark.parametrize(
    "verb, cls",
    [
        ("stats", dataset_cmd.DatasetStatsCommand),
        ("print", dataset_cmd.DatasetPrintCommand),
        ("csv", dataset_cmd.DatasetCsvCommand),
    ],
)
def test_leaf_parser_and_help(tmp_path: Path, verb: str, cls: type) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    ap = get_argparse(settings)
    ns = ap.parse_args(
        [
            "dataset",
            verb,
            "-s",
            "url",
            "raw_text",
            "-c",
            "First",
            "Second",
            "-t",
            "a",
            "b",
        ]
    )
    assert ns.command_cls is cls
    assert ns.only_signals == [URLSignal, RawTextSignal]
    assert ns.only_collabs == ["First", "Second"]
    assert ns.only_tags == ["a", "b"]
    with patch("sys.stdout", new=StringIO()) as out, pytest.raises(SystemExit) as exc:
        ap.parse_args(["dataset", verb, "--help"])
    assert exc.value.code == 0
    assert "--only-signals" in out.getvalue()
    assert "--only-content" in out.getvalue()
    assert "--only-collabs" in out.getvalue()
    assert "--only-tags" in out.getvalue()


def test_rebuild_indices_parser_has_no_record_filters(tmp_path: Path) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    ap = get_argparse(settings)
    ns = ap.parse_args(["dataset", "rebuild-indices", "-s", "url", "raw_text"])
    assert ns.command_cls is dataset_cmd.DatasetRebuildIndicesCommand
    assert ns.only_signals == [URLSignal, RawTextSignal]
    for flag in ("-c", "-t"):
        with patch("sys.stderr", new=StringIO()), pytest.raises(SystemExit) as exc:
            ap.parse_args(["dataset", "rebuild-indices", flag, "First"])
        assert exc.value.code == 2
    with patch("sys.stdout", new=StringIO()) as out, pytest.raises(SystemExit) as exc:
        ap.parse_args(["dataset", "rebuild-indices", "--help"])
    assert exc.value.code == 0
    assert "--only-signals" in out.getvalue()
    assert "--only-content" in out.getvalue()
    assert "--only-collabs" not in out.getvalue()
    assert "--only-tags" not in out.getvalue()


@pytest.mark.parametrize("args", [("-c", "First"), ("-t", "alpha")])
def test_legacy_rebuild_ignores_record_filters(
    selected_data: CLISettings, args: tuple[str, ...]
) -> None:
    run(selected_data, "-r", "-s", "url", *args)
    current = selected_data.indices.get_current_signal_type_index(URLSignal)
    assert current is not None
    contents = selected_data.banks.bank_content_get(
        m.metadata for m in current.index.query(SPECIAL_SIGNAL)
    )
    assert sorted(c.bank.name for c in contents) == sorted(["First", SECOND_COLLAB])


def test_group_help_teaches_only_verbs(tmp_path: Path) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    with patch("sys.stdout", new=StringIO()) as out, pytest.raises(SystemExit) as exc:
        get_argparse(settings).parse_args(["dataset", "--help"])
    assert exc.value.code == 0
    help_text = out.getvalue()
    for verb in ("rebuild-indices", "csv", "stats", "print", "index-benchmark"):
        assert verb in help_text
    assert "--print-signals" not in help_text
    assert "--signal-summary" not in help_text
    assert "--clear-indices" not in help_text


@pytest.mark.parametrize("help_flag", ["-h", "--h", "--he", "--hel", "--help"])
@pytest.mark.parametrize("selectors", [(), ("-s", "url"), ("-c", "First", "-P")])
def test_legacy_selectors_before_help(
    tmp_path: Path, help_flag: str, selectors: tuple[str, ...]
) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    with patch("sys.stdout", new=StringIO()) as out, pytest.raises(SystemExit) as exc:
        get_argparse(settings).parse_args(["dataset", *selectors, help_flag])
    assert exc.value.code == 0
    assert "rebuild-indices" in out.getvalue()
    assert "--signal-summary" not in out.getvalue()


def test_legacy_abbreviations_remain_supported(selected_data: CLISettings) -> None:
    assert run(selected_data, "--signal-summ", "--only-signal", "url") == run(
        selected_data, "stats", "-s", "url"
    )
    assert run(selected_data, "--print-signals", "-s", "url") == run(
        selected_data, "print", "-s", "url"
    )


@pytest.mark.parametrize(
    "args",
    [
        ("csv", "-S"),
        ("csv", "--csv"),
        ("stats", "-P"),
        ("print", "-z"),
        ("rebuild-indices", "-r"),
        ("print", "--csv"),
        ("print", "--print-signals", "-s", "url"),
        ("print", "--he"),
        ("-P", "csv"),
        ("-r", "stats"),
        ("-s", "url", "csv"),
        ("stats", "-s", "url", "-C", "text"),
        ("-P", "--csv", "-S"),
        ("-X", "-r"),
        ("unknown-verb",),
    ],
)
def test_reject_mixed_or_invalid_invocations(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    with pytest.raises(SystemExit) as exc:
        get_argparse(settings).parse_args(["dataset", *args])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "canonical, legacy",
    [
        (("stats",), ()),
        (("stats", "-z"), ("--signal-summary", "-z")),
        (("stats", "-s", "url", "-c", "First"), ("-s", "url", "-c", "First")),
        (("print", "-s", "url"), ("-P", "-s", "url")),
        (("print", "-s", "url", "-S"), ("-P", "-s", "url", "-S")),
        (
            ("csv", "-s", "url", "-t", "beta"),
            ("-P", "--csv", "-s", "url", "-t", "beta"),
        ),
        (("stats",), ("--csv",)),  # An output flag alone did not select print.
    ],
)
def test_legacy_output_compatibility(
    selected_data: CLISettings, canonical: tuple[str, ...], legacy: tuple[str, ...]
) -> None:
    assert run(selected_data, *canonical) == run(selected_data, *legacy)


def test_legacy_selector_values_can_be_verb_names(selected_data: CLISettings) -> None:
    assert run(selected_data, "-c", "print") == ""
    assert run(selected_data, "-t", "csv") == ""


def test_counts_and_filters(selected_data: CLISettings) -> None:
    assert run(selected_data, "stats") == "raw_text: 2\nurl: 1\n"
    assert run(selected_data, "stats", "-C", "text") == "raw_text: 2\n"
    assert (
        run(selected_data, "stats", "-c", "disabled", "-s", "url", "-z") == "url: 0\n"
    )
    assert run(selected_data, "stats", "-s", "url", "-t", "alpha", "beta") == "url: 1\n"
    assert (
        run(selected_data, "stats", "-c", "First", "-s", "raw_text", "url")
        == "raw_text: 1\nurl: 1\n"
    )
    zeroes = run(selected_data, "stats", "-z").splitlines()
    assert zeroes[:2] == ["raw_text: 2", "url: 1"]
    assert zeroes[2:] == sorted(zeroes[2:])
    assert len(zeroes) == len(selected_data.get_all_signal_types())


def test_csv_schema_escaping_and_opinions(selected_data: CLISettings) -> None:
    output = run(selected_data, "csv", "-s", "url")
    reader = csv.DictReader(StringIO(output))
    assert reader.fieldnames == [
        "signal_type",
        "signal_str",
        "collab",
        "category",
        "tags",
    ]
    rows = list(reader)
    assert len(rows) == 2
    assert {r["signal_str"] for r in rows} == {SPECIAL_SIGNAL}
    assert {r["collab"] for r in rows} == {"First", SECOND_COLLAB}
    assert {r["category"] for r in rows} == {"DISPUTED"}
    first = next(r for r in rows if r["collab"] == "First")
    assert set(first["tags"].split()) == {"alpha", "negative", "comma,tag"}
    # A non-first opinion matches; retain the whole record, not just that opinion.
    filtered = list(
        csv.DictReader(StringIO(run(selected_data, "csv", "-t", "beta", "-s", "url")))
    )
    assert len(filtered) == 1 and filtered[0]["collab"] == SECOND_COLLAB
    assert set(filtered[0]["tags"].split()) == {"beta", "negative"}
    assert (
        run(selected_data, "csv", "-t", "absent")
        == "signal_type,signal_str,collab,category,tags\n"
    )


def test_human_rows_and_signals_only(selected_data: CLISettings) -> None:
    output = run(selected_data, "print", "-s", "url", "-c", "First")
    assert output.startswith(SPECIAL_SIGNAL + " DISPUTED ")
    assert "'First'" not in output
    assert "alpha" in output and "comma,tag" in output
    assert run(selected_data, "print", "-s", "url", "-S") == SPECIAL_SIGNAL + "\n"
    # Without a single explicit signal selector, retain the type prefix.
    assert (
        run(selected_data, "print", "-c", "First", "-C", "text", "-S")
        == "raw_text first text\n"
    )


@pytest.mark.parametrize("verb", ["stats", "print", "csv"])
def test_output_broken_pipe(selected_data: CLISettings, verb: str) -> None:
    class ClosedPipe(StringIO):
        def write(self, text: str) -> int:
            raise BrokenPipeError

    ns = get_argparse(selected_data).parse_args(["dataset", verb])
    with patch("sys.stdout", new=ClosedPipe()):
        execute_command(selected_data, ns)


@pytest.mark.parametrize("args", [("rebuild-indices",), ("-r",)])
def test_rebuild_does_not_suppress_write_errors(
    selected_data: CLISettings, args: tuple[str, ...]
) -> None:
    legacy = selected_data.legacy_index.dir / "url.index"
    legacy.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_bytes(b"old index")
    with patch.object(
        selected_data.indices, "store_signal_type_index", side_effect=BrokenPipeError
    ):
        with pytest.raises(BrokenPipeError):
            run(selected_data, *args, "-s", "url")
    # Until the bank content index is built, match still has the legacy one
    assert legacy.read_bytes() == b"old index"


@pytest.mark.parametrize("args", [("rebuild-indices", "--clear"), ("-X",)])
def test_clear_only_retains_fetched_state(
    selected_data: CLISettings, args: tuple[str, ...]
) -> None:
    selection = DatasetSubcommandsImpl(only_signals=[URLSignal, RawTextSignal])
    selection.rebuild(selected_data)
    store = selected_data._state.exchange_and_bank_store
    before = list(store._db.iterdump())
    assert before
    with patch.object(
        FetchCommand, "execute", side_effect=AssertionError("must not fetch")
    ):
        assert run(selected_data, *args, "-s", "url") == ""
    assert selected_data.indices.get_current_signal_type_index(URLSignal) is None
    assert (
        selected_data.indices.get_current_signal_type_index(RawTextSignal) is not None
    )
    assert before == list(store._db.iterdump())


@pytest.mark.parametrize("demo", [True, False])
@pytest.mark.parametrize("args", [("rebuild-indices", "--clear"), ("-X",)])
def test_clear_empty_state_never_fetches(
    tmp_path: Path, demo: bool, args: tuple[str, ...]
) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    if not demo:
        settings.exchanges.exchange_update(
            CollaborationConfigBase("unfetched", api="sample"), create=True
        )
    path = settings.legacy_index.dir / "url.index"
    path.write_bytes(b"old index")
    with patch.object(
        FetchCommand, "execute", side_effect=AssertionError("must not fetch")
    ):
        assert run(settings, *args) == ""
    assert not path.exists()
    assert not any(settings._state.fetched_state_dir.rglob("*.pickle"))


def test_clear_selected_content_and_empty_rebuild(selected_data: CLISettings) -> None:
    DatasetSubcommandsImpl(only_signals=[URLSignal, RawTextSignal]).rebuild(
        selected_data
    )
    run(selected_data, "rebuild-indices", "--clear", "-C", "text")
    assert selected_data.indices.get_current_signal_type_index(RawTextSignal) is None
    assert selected_data.indices.get_current_signal_type_index(URLSignal) is not None


def test_rebuild_replaces_legacy_indices(selected_data: CLISettings) -> None:
    index_dir = selected_data.legacy_index.dir
    index_dir.mkdir(parents=True, exist_ok=True)
    for name in ("url", "raw_text"):
        (index_dir / f"{name}.index").write_bytes(b"old index")
    # Only the selected types' legacy indices are deleted
    run(selected_data, "rebuild-indices", "-s", "url")
    assert [p.name for p in index_dir.glob("*.index")] == ["raw_text.index"]
    current = selected_data.indices.get_current_signal_type_index(URLSignal)
    assert current is not None
    # From the bank content of both collabs with the signal
    contents = selected_data.banks.bank_content_get(
        m.metadata for m in current.index.query(SPECIAL_SIGNAL)
    )
    assert sorted(c.bank.name for c in contents) == sorted(["First", SECOND_COLLAB])
    run(selected_data, "rebuild-indices", "--incremental")
    assert not list(index_dir.glob("*.index"))


def test_canonical_sample_and_fetch_match(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    assert "url: 1" in te_cli.cli_call("dataset", "stats")
    te_cli.cli_call("dataset", "rebuild-indices", "--clear")
    te_cli.cli_call("fetch")  # Uses the shared helper, not DatasetCommand startup.
    te_cli.assert_cli_output(
        ("match", "text", "--", RawTextSignal.get_examples()[0]),
        "raw_text 100% (SAMPLE_SIGNALS) INVESTIGATION_SEED",
    )
    assert "INVESTIGATION_SEED" in te_cli.cli_call("dataset", "print", "-s", "url")
    assert te_cli.cli_call("dataset", "csv", "-s", "url").startswith(
        "signal_type,signal_str,collab,category,tags\n"
    )


def _fetched_content(settings: CLISettings, text: str) -> t.Set[int]:
    """The ids of the bank content of fetched records with this text"""
    return {
        i.bank_content_id
        for i in settings.banks.bank_yield_content(RawTextSignal)
        if i.signal_val == text
    }


def test_rebuild_bank_indices(selected_data: CLISettings) -> None:
    banks = selected_data.banks
    fetched = _fetched_content(selected_data, "first text")
    assert len(fetched) == 1
    ids = []
    for name, text in (("A", "first text"), ("B", "first text"), ("B", "other words")):
        if name not in banks.get_banks():
            banks.bank_update(BankConfig(name, 1.0), create=True)
        ids.append(banks.bank_add_content(name, {RawTextSignal: text}))

    run(selected_data, "rebuild-indices")
    assert selected_data.legacy_index.load(RawTextSignal) is None
    current = selected_data.indices.get_current_signal_type_index(RawTextSignal)
    assert current is not None
    assert {m.metadata for m in current.index.query("first text")} == {
        ids[0],
        ids[1],
        *fetched,
    }
    # No bank content of this type, so no index
    assert selected_data.indices.get_current_signal_type_index(VideoMD5Signal) is None
    assert current.checkpoint == selected_data.banks.get_current_index_build_target(
        RawTextSignal
    )

    classifier = SignalTypeMatchClassifier(
        selected_data.signal_types,
        selected_data.content_types,
        selected_data.indices,
        banks,
    )
    result = classifier.classify(TextContent.fromStr("first text"))
    assert set(result.labels) == {"A", "B", "First"}

    # Only the selected signal types are rebuilt
    banks.bank_delete("A")
    banks.bank_delete("B")
    run(selected_data, "rebuild-indices", "-s", "url")
    current = selected_data.indices.get_current_signal_type_index(RawTextSignal)
    assert current is not None
    assert len(current.index.query("first text")) == 3
    run(selected_data, "rebuild-indices", "-s", "raw_text")
    current = selected_data.indices.get_current_signal_type_index(RawTextSignal)
    assert current is not None
    assert {m.metadata for m in current.index.query("first text")} == fetched


def test_fetch_builds_and_clear_removes_bank_indices(tmp_path: Path) -> None:
    settings, _ = _get_settings(CLiConfig(), tmp_path)
    FetchCommand().execute(settings)
    current = settings.indices.get_current_signal_type_index(RawTextSignal)
    assert current is not None
    item = next(settings.banks.bank_yield_content(RawTextSignal))
    assert item.bank_content_id in {
        m.metadata for m in current.index.query(item.signal_val)
    }

    run(settings, "rebuild-indices", "--clear", "-s", "raw_text")
    assert settings.indices.get_current_signal_type_index(RawTextSignal) is None
    assert settings.indices.get_current_signal_type_index(URLSignal) is not None
    run(settings, "rebuild-indices", "--clear")
    assert not list(settings.indices.dir.iterdir())


def test_rebuild_bank_indices_incremental(selected_data: CLISettings) -> None:
    banks = selected_data.banks
    fetched = _fetched_content(selected_data, "first text")
    banks.bank_update(BankConfig("B", 1.0), create=True)
    first = banks.bank_add_content("B", {RawTextSignal: "first text"})
    # Builds a missing index
    run(selected_data, "rebuild-indices", "--incremental")
    gone = banks.bank_add_content("B", {RawTextSignal: "other words"})
    banks.bank_remove_content("B", gone)
    second = banks.bank_add_content("B", {RawTextSignal: "first text"})
    url = banks.bank_add_content("B", {URLSignal: "a.com"})

    run(selected_data, "rebuild-indices", "--incremental", "-s", "raw_text")
    current = selected_data.indices.get_current_signal_type_index(RawTextSignal)
    assert current is not None
    assert {m.metadata for m in current.index.query("first text")} == {
        first,
        second,
        *fetched,
    }
    # Only raw_text was updated
    url_current = selected_data.indices.get_current_signal_type_index(URLSignal)
    assert url_current is not None
    assert url_current.index.query("a.com") == []
    checkpoint = current.checkpoint

    run(selected_data, "rebuild-indices", "--incremental")
    url_current = selected_data.indices.get_current_signal_type_index(URLSignal)
    assert url_current is not None
    assert [m.metadata for m in url_current.index.query("a.com")] == [url]

    # The same checkpoint as a full rebuild
    run(selected_data, "rebuild-indices", "-s", "raw_text")
    current = selected_data.indices.get_current_signal_type_index(RawTextSignal)
    assert current is not None
    assert current.checkpoint == checkpoint

    with pytest.raises(SystemExit):
        run(selected_data, "rebuild-indices", "--clear", "--incremental")
