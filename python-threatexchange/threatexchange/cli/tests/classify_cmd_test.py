# Copyright (c) Meta Platforms, Inc. and affiliates.

from io import BytesIO, TextIOWrapper
from pathlib import Path
import sys
import typing as t
from unittest.mock import Mock

from PIL import Image
import pytest
import requests

from threatexchange.classifier.classifier import (
    ClassificationInfo,
    ClassificationResult,
    Classifier,
)
from threatexchange.classifier.openai_moderation import OpenAIModerationClassifier
from threatexchange.classifier.signal_type_match import SignalTypeMatchClassifier
from threatexchange.cli import main
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.storage.tests.store_test_helper import open_history_store
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.trend_query import TrendQuerySignal
from threatexchange.storage.interfaces import SignalQueryHistoryRecord


class _OnByDefault(Classifier):
    @classmethod
    def get_default_enabled_ratio(cls) -> float:
        return 1.0


class EchoClassifier(_OnByDefault):
    """Labels content with what it is, and has labels without weights"""

    created = 0

    def __init__(self) -> None:
        type(self).created += 1

    @classmethod
    def get_content_types(cls) -> list[type[ContentType]]:
        return [TextContent, PhotoContent, URLContent]

    def classify(self, content: ContentType) -> ClassificationResult:
        if isinstance(content, (TextContent, URLContent)):
            label = f"{content.get_name()}={content.value!r}"
        else:
            assert isinstance(content, PhotoContent)
            label = f"photo={content.path.suffix}"
        return ClassificationResult(
            {label: ClassificationInfo(True), "never": ClassificationInfo(False)}
        )


class VideoOnlyClassifier(_OnByDefault):
    """Accepts anything as a class, but only videos as an instance"""

    @classmethod
    def get_content_types(cls) -> list[type[ContentType]]:
        return [ContentType]

    def get_supported_content_types(self) -> list[type[ContentType]]:
        return [VideoContent]

    def classify(self, content: ContentType) -> ClassificationResult:
        assert isinstance(content, VideoContent)
        return ClassificationResult({"video": ClassificationInfo(True)})


class AnyClassifier(_OnByDefault):
    @classmethod
    def get_content_types(cls) -> list[type[ContentType]]:
        return [ContentType]

    def classify(self, content: ContentType) -> ClassificationResult:
        return ClassificationResult({"any": ClassificationInfo(True)})


class CantCreateClassifier(EchoClassifier):
    def __init__(self) -> None:
        raise RuntimeError("no credentials")


class CantClassifyClassifier(EchoClassifier):
    def classify(self, content: ContentType) -> ClassificationResult:
        raise RuntimeError("service is down")


TInstall = t.Callable[..., None]


@pytest.fixture
def install(monkeypatch: pytest.MonkeyPatch) -> TInstall:
    """Replace the built-in classifiers"""

    def ret(*classifiers: type[Classifier]) -> None:
        monkeypatch.setattr(main, "_DEFAULT_CLASSIFIERS", classifiers)

    return ret


@pytest.fixture
def photo(tmp_path: Path) -> str:
    path = tmp_path / "photo.png"
    Image.new("RGB", (4, 4)).save(path)
    return str(path)


def _set_stdin(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    # Commands read stdin.buffer, which StringIO doesn't have
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(BytesIO(text.encode())))


def _enable(te_cli: ThreatExchangeCLIE2eHelper, name: str) -> None:
    te_cli.cli_call("config", "classifier", "edit", name, "--enable")


@pytest.fixture
def no_matching(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    """Turn off the one built-in classifier that is on by default"""
    name = SignalTypeMatchClassifier.get_name()
    te_cli.cli_call("config", "classifier", "edit", name, "--disable")


@pytest.mark.usefixtures("no_matching")
def test_enabled_classifier(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    _enable(te_cli, "dummy_text")
    assert te_cli.cli_call("classify", "--", "hello", "world") == (
        "--\n  dummy_text  consonant(0.64) vowel(0.27)\n"
    )
    assert te_cli.cli_call("classify", "--show-all", "--", "hello", "world") == (
        "--\n"
        "  dummy_text\n"
        "    consonant  0.64  FLAGGED\n"
        "    digit      0.00\n"
        "    has_email  0.00\n"
        "    has_url    0.00\n"
        "    vowel      0.27  FLAGGED\n"
    )
    assert te_cli.cli_call("classify", "--", "?") == "--\n  dummy_text  None\n"


@pytest.mark.usefixtures("no_matching")
def test_none_enabled(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    assert te_cli.cli_call("classify", "--", "hello") == ""
    err = capsys.readouterr().err
    assert "--: no classifier to run on text content" in err
    assert "config classifier list" in err


def test_labels_without_weights(
    te_cli: ThreatExchangeCLIE2eHelper, install: TInstall
) -> None:
    install(EchoClassifier)
    assert te_cli.cli_call("classify", "--", "a") == "--\n  echo  text='a'\n"
    assert te_cli.cli_call("classify", "-a", "--", "a") == (
        "--\n  echo\n    never\n    text='a'    FLAGGED\n"
    )


def test_input_kinds(
    te_cli: ThreatExchangeCLIE2eHelper,
    install: TInstall,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    photo: str,
) -> None:
    install(EchoClassifier)
    text = tmp_path / "text.txt"
    text.write_text("in a file\n")

    # Several inputs share the classifier
    EchoClassifier.created = 0
    assert te_cli.cli_call("classify", photo, str(text), "--", "a", "b") == (
        f"{photo}\n  echo  photo=.png\n"
        f"{text}\n  echo  text='in a file\\n'\n"
        "--\n  echo  text='a b'\n"
    )
    assert EchoClassifier.created == 1

    assert te_cli.cli_call("classify", "photo", photo, photo) == (
        f"{photo}\n  echo  photo=.png\n" * 2
    )
    for args in ([], ["text"]):
        _set_stdin(monkeypatch, f"-- piped\n{text}\n")
        assert te_cli.cli_call("classify", *args) == (
            f"--\n  echo  text='piped'\n{text}\n  echo  text='in a file\\n'\n"
        )
    for args in (["-"], ["text", "-"]):
        _set_stdin(monkeypatch, "piped")
        assert te_cli.cli_call("classify", *args) == "-\n  echo  text='piped'\n"

    # Looks like hashes, but we said that it's text
    assert te_cli.cli_call("classify", "text", "--", "pdq", "is", "a", "hash") == (
        "--\n  echo  text='pdq is a hash'\n"
    )


def test_urls(
    te_cli: ThreatExchangeCLIE2eHelper,
    install: TInstall,
    monkeypatch: pytest.MonkeyPatch,
    photo: str,
) -> None:
    install(EchoClassifier)
    get = Mock(return_value=Mock(content=Path(photo).read_bytes()))
    monkeypatch.setattr(requests, "get", get)
    url = "https://example.invalid/a.png"

    # The URL itself is the content
    assert te_cli.cli_call("classify", "url", url) == f"{url}\n  echo  url='{url}'\n"
    get.assert_not_called()

    # What it points to is the content
    assert te_cli.cli_call("classify", url) == f"{url}\n  echo  photo=.png\n"
    get.assert_called_once()

    get.side_effect = requests.ConnectionError("test failure")
    with pytest.raises(CommandError, match="^Download failed: test failure$") as exc:
        te_cli.cli_call("classify", url)
    assert exc.value.returncode == 3


def test_only_runs_on_supported_content(
    te_cli: ThreatExchangeCLIE2eHelper,
    install: TInstall,
    tmp_path: Path,
    photo: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    video = tmp_path / "video.mp4"
    video.write_bytes(b"not checked")

    install(EchoClassifier, VideoOnlyClassifier)
    assert te_cli.cli_call("classify", photo, str(video)) == (
        f"{photo}\n  echo  photo=.png\n{video}\n  video_only  video\n"
    )

    install(EchoClassifier)
    assert te_cli.cli_call("classify", str(video), photo) == (
        f"{photo}\n  echo  photo=.png\n"
    )
    assert f"{video}: no classifier to run on video content" in capsys.readouterr().err

    install(AnyClassifier)
    assert te_cli.cli_call("classify", str(video)) == f"{video}\n  any  any\n"


def test_classifier_filter(
    te_cli: ThreatExchangeCLIE2eHelper, install: TInstall
) -> None:
    install(AnyClassifier, CantCreateClassifier, EchoClassifier)
    # The broken one isn't even created
    assert te_cli.cli_call("classify", "-c", "any", "--", "a") == "--\n  any  any\n"
    assert te_cli.cli_call(
        "classify", "--classifier", "echo", "--classifier", "any", "--", "a"
    ) == ("--\n  any   any\n  echo  text='a'\n")

    te_cli.assert_cli_usage_error(
        ["classify", "-c", "bogus", "--", "a"],
        "No such classifier 'bogus'. Installed classifiers: any, cant_create, echo",
    )
    te_cli.cli_call("config", "classifier", "edit", "any", "--disable")
    te_cli.assert_cli_usage_error(
        ["classify", "-c", "any", "-c", "echo", "--", "a"],
        "The any classifier is disabled. .*config classifier edit any --enable",
    )


def test_classifier_filter_ignores_fractional_ratio(
    te_cli: ThreatExchangeCLIE2eHelper, install: TInstall
) -> None:
    install(AnyClassifier, EchoClassifier)
    # So small that the draw on the ratio never picks it
    te_cli.cli_call("config", "classifier", "edit", "any", "--enabled-ratio", "1e-12")
    assert te_cli.cli_call("classify", "--", "a") == "--\n  echo  text='a'\n"
    assert te_cli.cli_call("classify", "-c", "any", "--", "a") == "--\n  any  any\n"


@pytest.mark.parametrize(
    ("broken", "error"),
    [
        (CantCreateClassifier, "cant_create: error: no credentials"),
        (CantClassifyClassifier, "cant_classify: error: service is down"),
    ],
)
def test_classifier_errors(
    te_cli: ThreatExchangeCLIE2eHelper,
    install: TInstall,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    broken: type[Classifier],
    error: str,
) -> None:
    def fails() -> tuple[str, str]:
        # Unlike cli_call, this keeps the output of a command that raises
        args = ["classify", "--", "a"]
        monkeypatch.setattr(sys, "argv", ["threatexchange", *args])
        with pytest.raises(CommandError) as exc:
            main.inner_main(args, state_dir=tmp_path)
        assert exc.value.returncode == 1
        out, err = capsys.readouterr()
        return out, err

    install(broken, EchoClassifier)
    out, err = fails()
    assert [line.split() for line in out.splitlines()] == [["--"], ["echo", "text='a'"]]
    assert err == f"{error}\n"

    install(broken)
    assert fails()[1] == f"{error}\n"


def test_invalid_input_stops_everything(
    te_cli: ThreatExchangeCLIE2eHelper,
    install: TInstall,
    tmp_path: Path,
    photo: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install(EchoClassifier)
    classified = []
    classify = EchoClassifier.classify

    def record(self: EchoClassifier, content: ContentType) -> ClassificationResult:
        classified.append(content)
        return classify(self, content)

    monkeypatch.setattr(EchoClassifier, "classify", record)
    text = tmp_path / "text.txt"
    text.write_text("not a photo")
    # Even after a valid one
    te_cli.assert_cli_usage_error(
        ("classify", "photo", photo, str(text)), "is not an image"
    )
    assert classified == []


def test_signal_values(te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path) -> None:
    te_cli.cli_call("fetch")
    pdq = PdqSignal.get_examples()[0]
    labels = "  signal_type_match  SAMPLE_SIGNALS(pdq:0)\n"
    assert te_cli.cli_call("classify", "pdq", pdq) == f"{pdq}\n{labels}"
    # Read as the output of the hash command
    assert te_cli.cli_call("classify", "--", "pdq", pdq) == f"--\n{labels}"
    # Each row is its own input
    rows = tmp_path / "rows.txt"
    rows.write_text(f"pdq {pdq}\nvideo_md5 {'a' * 32}\n")
    assert te_cli.cli_call("classify", str(rows)) == (
        f"{rows}\n{labels}{rows}\n  signal_type_match  None\n"
    )
    # Its index looks for queries in text, so its own JSON isn't a match
    te_cli.assert_cli_usage_error(
        ["classify", "trend_query", TrendQuerySignal.get_examples()[0]],
        "trend_query signals can't be matched",
    )


def test_signal_values_without_signal_type_match(
    te_cli: ThreatExchangeCLIE2eHelper,
    install: TInstall,
    capsys: pytest.CaptureFixture[str],
) -> None:
    install(EchoClassifier)
    assert te_cli.cli_call("classify", "pdq", PdqSignal.get_examples()[0]) == ""
    assert "no classifier to run on signals content" in capsys.readouterr().err


def test_unknown_history_id(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    te_cli.assert_cli_usage_error(
        ["classify", "m244083ed-f3e3-4468-8104-cc0b9add7f36"],
        "No such match history id",
    )


def test_rejects_history_ids_and_records_none(
    te_cli: ThreatExchangeCLIE2eHelper,
    install: TInstall,
    photo: str,
    tmp_path: Path,
) -> None:
    install(EchoClassifier)
    te_cli.cli_call("classify", photo)
    history = open_history_store(tmp_path)
    assert history.list() == []

    # From stdin, which names inputs differently
    record = SignalQueryHistoryRecord("stdin", "/tmp/x", {"pdq": "0" * 64}, "photo")
    history.append(record)
    te_cli.assert_cli_usage_error(
        ["classify", f"m{record.id}"],
        f"^m{record.id} is a match history id, which can't be classified",
    )


def test_bad_config_only_breaks_classify(
    te_cli: ThreatExchangeCLIE2eHelper, tmp_path: Path, photo: str
) -> None:
    (tmp_path / "core_iface_configs.json").write_text(
        '{"classifiers": {"dummy_text": "on"}}'
    )
    te_cli.assert_cli_usage_error(["classify", "--", "a"], "Invalid enabled ratio")
    te_cli.cli_call("hash", photo)


@pytest.mark.usefixtures("no_matching")
def test_openai(
    te_cli: ThreatExchangeCLIE2eHelper,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    name = OpenAIModerationClassifier.get_name()
    _enable(te_cli, name)
    response = Mock()
    response.json.return_value = {
        "results": [
            {
                "categories": {"hate": True, "harassment": True},
                "category_scores": {"hate": 0.85, "harassment": 0.0072},
            }
        ]
    }
    post = Mock(return_value=response)
    monkeypatch.setattr(requests, "post", post)

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(CommandError, match="No classifier could be created"):
        te_cli.cli_call("classify", "--", "hello world")
    err = capsys.readouterr().err
    assert f"{name}: error: Set OPENAI_API_KEY environment variable" in err
    post.assert_not_called()

    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-test-key")
    assert te_cli.cli_call("classify", "--", "hello world") == (
        f"--\n  {name}  harassment(0.72%) hate(85.00%)\n"
    )
    post.assert_called_once()
    assert post.call_args.kwargs["json"] == {
        "input": "hello world",
        "model": "omni-moderation-latest",
    }


# Its PDQ matches the sample data
_SAMPLE_PHOTO = str(
    Path(__file__).parent.parent.parent / "tests/hashing/resources/sample-b.jpg"
)


def test_signal_type_match_in_demo_mode(
    te_cli: ThreatExchangeCLIE2eHelper, capsys: pytest.CaptureFixture[str]
) -> None:
    """With no setup, it fetches the sample data, and labels with bank names"""
    assert te_cli.cli_call("classify", "photo", _SAMPLE_PHOTO) == (
        f"{_SAMPLE_PHOTO}\n  signal_type_match  SAMPLE_SIGNALS(pdq:0)\n"
    )
    err = capsys.readouterr().err
    assert "we'll call `fetch` for you" in err
    assert "entering demo mode" in err

    # Only once
    assert te_cli.cli_call("classify", "--", "matches nothing") == (
        "--\n  signal_type_match  None\n"
    )
    assert "fetch" not in capsys.readouterr().err


def test_signal_type_match_ignore_bank(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    """Content labeled to be ignored isn't labeled with the bank it matches"""
    expected = f"{_SAMPLE_PHOTO}\n  signal_type_match  SAMPLE_SIGNALS(pdq:0)\n"
    assert te_cli.cli_call("classify", "photo", _SAMPLE_PHOTO) == expected
    te_cli.cli_call("label", "ignore", "--bank", _SAMPLE_PHOTO)
    # With no rebuild
    ignored = f"{_SAMPLE_PHOTO}\n  signal_type_match  None\n"
    assert te_cli.cli_call("classify", "photo", _SAMPLE_PHOTO) == ignored
    te_cli.cli_call("dataset", "rebuild-indices")
    assert te_cli.cli_call("classify", "photo", _SAMPLE_PHOTO) == ignored


def test_signal_type_match_without_indices(
    te_cli: ThreatExchangeCLIE2eHelper,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With a configured collaboration, it says to fetch, and others still run"""
    hashes = tmp_path / "hashes.txt"
    hashes.write_text(f"pdq {PdqSignal.get_examples()[0]}\n")
    te_cli.cli_call(
        "config", "collab", "edit", "local_file", "-C", "EX", f"--file={hashes}"
    )
    _enable(te_cli, "dummy_text")
    assert te_cli.cli_call("classify", "--", "a") == (
        "--\n  dummy_text         vowel(1.00)\n  signal_type_match  None\n"
    )
    err = capsys.readouterr().err
    assert "signal_type_match: no indices to match against" in err
    assert "fetch` for you" not in err
    assert not list(tmp_path.glob("**/*.index*"))
