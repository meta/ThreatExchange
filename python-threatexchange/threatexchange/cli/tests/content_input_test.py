# Copyright (c) Meta Platforms, Inc. and affiliates.

import io
import pathlib
import typing as t

from PIL import Image
import pytest

from threatexchange.cli.cli_config import CLISettings, CliState
from threatexchange.cli.content_input import ParsedInput, resolve_inputs
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.helpers import InputKind
from threatexchange.cli.main import _get_settings
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.signals import SignalsContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.trend_query import TrendQuerySignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.storage.interfaces import SignalQueryHistoryRecord

A_PDQ = "a" * 64
B_PDQ = "b" * 64
MD5 = "d41d8cd98f00b204e9800998ecf8427e"


@pytest.fixture
def settings(tmp_path: pathlib.Path) -> t.Iterator[CLISettings]:
    state = tmp_path / "state"
    ret = _get_settings(CliState([], state).get_persistent_config(), state)[0]
    yield ret
    ret.close()


def _resolve(
    settings: CLISettings,
    *args: str,
    only_signal: t.Optional[t.Type[SignalType]] = None,
    as_hashes: bool = False,
) -> t.List[ParsedInput]:
    return resolve_inputs(
        settings, args, only_signal=only_signal, as_hashes=as_hashes, verb="match"
    )


def _signals(content: ContentType) -> t.Dict[t.Type[SignalType], str]:
    assert isinstance(content, SignalsContent)
    return {s_type: str(signal) for s_type, signal in content.signals.items()}


def test_content(settings: CLISettings, tmp_path: pathlib.Path) -> None:
    photo = tmp_path / "a.png"
    Image.new("RGB", (8, 8)).save(photo)
    no_extension = tmp_path / "photo_file"
    no_extension.write_bytes(photo.read_bytes())
    text = tmp_path / "a.txt"
    text.write_text("some text")

    parsed = _resolve(
        settings, str(photo), str(no_extension), str(text), "--", "a", "b"
    )
    assert [p.content for p in parsed] == [
        PhotoContent(photo),
        PhotoContent(no_extension),
        TextContent("some text"),
        TextContent("a b"),
    ]
    assert [p.kind for p in parsed] == [InputKind.FILE] * 3 + [InputKind.RAW_TEXT]
    assert parsed[0].name == parsed[0].content_ref == str(photo)

    (parsed_url,) = _resolve(settings, "url", "example.com")
    assert parsed_url.content == URLContent("example.com")
    assert parsed_url.kind is InputKind.URL
    assert parsed_url.content_ref == "example.com"


def test_stdin(settings: CLISettings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"some text")))
    (parsed,) = _resolve(settings)
    assert parsed.content == TextContent("some text")
    assert parsed.kind is InputKind.STDIN


@pytest.mark.parametrize("signal_type", [PdqSignal, RawTextSignal, TrendQuerySignal])
def test_signal_value(settings: CLISettings, signal_type: t.Type[SignalType]) -> None:
    value = signal_type.get_examples()[0]
    (parsed,) = _resolve(settings, signal_type.get_name(), value)
    assert _signals(parsed.content) == {signal_type: value}
    assert parsed.kind is InputKind.RAW_HASH
    (parsed,) = _resolve(settings, value, only_signal=signal_type)
    assert _signals(parsed.content) == {signal_type: value}


def test_url_signal_value(settings: CLISettings) -> None:
    # A leading "url" is the content type instead
    (parsed,) = _resolve(settings, "example.com", only_signal=URLSignal)
    assert _signals(parsed.content) == {URLSignal: "example.com"}


@pytest.mark.parametrize("as_hashes", [False, True])
def test_each_row_is_its_own_content(
    settings: CLISettings, tmp_path: pathlib.Path, as_hashes: bool
) -> None:
    rows = tmp_path / "rows.txt"
    rows.write_text(f"pdq {A_PDQ}\nvideo_md5 {MD5}\n\npdq {B_PDQ}\n")
    parsed = _resolve(settings, str(rows), as_hashes=as_hashes)
    signals: t.List[t.Dict[t.Type[SignalType], str]] = [
        {PdqSignal: A_PDQ},
        {VideoMD5Signal: MD5},
        {PdqSignal: B_PDQ},
    ]
    assert [_signals(p.content) for p in parsed] == signals


def test_history_id(settings: CLISettings) -> None:
    record = SignalQueryHistoryRecord("file", "a", {"pdq": A_PDQ, "video_md5": MD5})
    settings.history.append(record)
    history_id = f"m{record.id}"

    (parsed,) = _resolve(settings, history_id)
    assert _signals(parsed.content) == {PdqSignal: A_PDQ, VideoMD5Signal: MD5}
    assert (parsed.kind, parsed.name) == (InputKind.HISTORY, history_id)
    # Limited by a leading type
    for name in ("photo", "pdq"):
        (parsed,) = _resolve(settings, name, history_id)
        assert _signals(parsed.content) == {PdqSignal: A_PDQ}


def test_invalid(settings: CLISettings, tmp_path: pathlib.Path) -> None:
    text = tmp_path / "a.txt"
    text.write_bytes(b"\xff")
    for args, error in [
        (("photo", str(text)), "is not an image"),
        (("text", str(text)), "can't decode"),
        (("pdq", str(text)), "not signal values"),
        (("url", "mailto:a@example.com"), "mailto:a@example.com"),
        (("pdq", A_PDQ, "zz"), "not a valid hash for pdq"),
        (("no_such_file",), "No such file"),
    ]:
        with pytest.raises(CommandError, match=error):
            _resolve(settings, *args)


def test_undecodable_image_is_not_sniffed_as_content(
    settings: CLISettings, tmp_path: pathlib.Path
) -> None:
    # Pillow 13 identifies these bytes as a TGA header, but can't decode them
    garbage = tmp_path / "garbage.bin"
    garbage.write_bytes(bytes(range(256)))
    with pytest.raises(CommandError, match="Can't tell what kind of content"):
        _resolve(settings, str(garbage))


def test_oversized_photo(
    settings: CLISettings, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    photo = tmp_path / "a.png"
    Image.new("RGB", (8, 8)).save(photo)
    # Pillow raises an error at twice this many pixels
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 8)
    for args in (("photo", str(photo)), (str(photo),)):
        with pytest.raises(CommandError):
            _resolve(settings, *args)
