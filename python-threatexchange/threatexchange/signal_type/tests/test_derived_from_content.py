# Copyright (c) Meta Platforms, Inc. and affiliates.

import hashlib
from pathlib import Path
import random

from PIL import Image
import pytest

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.signal_base import DerivedFromContent, SignalType
from threatexchange.signal_type.trend_query import TrendQuerySignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.signal_type.url_md5 import UrlMD5Signal


@pytest.mark.parametrize(
    "signal_type",
    [
        PdqSignal,
        RawTextSignal,
        URLSignal,
        UrlMD5Signal,
        VideoMD5Signal,
        VideoSHA256Signal,
    ],
)
def test_derived_types(signal_type: type[SignalType]) -> None:
    assert issubclass(signal_type, DerivedFromContent)


def test_trend_query_is_not_derived() -> None:
    assert not issubclass(TrendQuerySignal, DerivedFromContent)


def test_methods_are_required() -> None:
    class Incomplete(DerivedFromContent):
        pass

    with pytest.raises(TypeError, match="compare_signal.*fromContent"):
        Incomplete()  # type: ignore[abstract]


def test_file_hasher_from_file_backed_content(tmp_path: Path) -> None:
    file = tmp_path / "video.mp4"
    file.write_bytes(b"not really a video")
    expected = VideoMD5Signal(hashlib.md5(b"not really a video").digest())
    assert VideoMD5Signal.fromContent(FileContent.fromPath(file)) == expected
    assert VideoMD5Signal.fromContent(VideoContent.fromPath(file)) == expected


def test_file_hasher_without_a_signal(tmp_path: Path) -> None:
    photo = tmp_path / "photo.png"
    pixels = random.Random(0).randbytes(16 * 16 * 3)
    Image.frombytes("RGB", (16, 16), pixels).resize((256, 256)).save(photo)
    signal = PdqSignal.fromContent(PhotoContent.fromPath(photo))
    assert signal == PdqSignal.fromStr(PdqSignal.hash_from_file(photo))

    # Below the PDQ quality threshold
    blank = tmp_path / "blank.png"
    Image.new("RGB", (256, 256)).save(blank)
    assert PdqSignal.fromContent(PhotoContent.fromPath(blank)) is None


def test_text_hasher(tmp_path: Path) -> None:
    url = "https://example.invalid/a"
    expected = UrlMD5Signal.fromStr(UrlMD5Signal.hash_from_str(url))
    assert UrlMD5Signal.fromContent(URLContent.fromStr(url)) == expected
    file = tmp_path / "url.txt"
    file.write_text(url)
    assert UrlMD5Signal.fromContent(FileContent.fromPath(file)) == expected


def test_url() -> None:
    url = "https://example.invalid/a"
    assert URLSignal.fromContent(URLContent.fromStr(url)) == URLSignal(url)


def test_raw_text() -> None:
    content = TextContent.fromStr(" Some text\n")
    assert RawTextSignal.fromContent(content) == RawTextSignal("Some text")
    assert RawTextSignal.fromContent(TextContent.fromStr(" \n")) is None


@pytest.mark.parametrize(
    ("signal_type", "content"),
    [
        (PdqSignal, TextContent("Some text")),
        (UrlMD5Signal, ContentType()),
        (URLSignal, TextContent("Some text")),
        (RawTextSignal, URLContent("https://example.invalid/a")),
    ],
)
def test_content_it_cannot_read(
    signal_type: type[DerivedFromContent], content: ContentType
) -> None:
    with pytest.raises(ValueError, match=f"Can't read {signal_type.__name__} from"):
        signal_type.fromContent(content)


def test_compare_signal_uses_the_banked_signals_threshold() -> None:
    # 1 character is over 5% of 19 characters, but not of 20
    short = RawTextSignal("abcdefghijklmnopqrs")
    long = RawTextSignal("abcdefghijklmnopqrst")
    assert not short.compare_signal(long).match
    assert long.compare_signal(short).match


def test_compare_signal_is_not_string_equality() -> None:
    signal = URLSignal("example.com/a")
    assert signal.compare_signal(URLSignal("https://www.example.com/a/")).match
    assert not signal.compare_signal(URLSignal("https://example.com/b")).match


def test_compare_content_without_a_signal(tmp_path: Path) -> None:
    text = RawTextSignal("Some text")
    assert not text.compare_content(TextContent.fromStr(" \n")).match

    blank = tmp_path / "blank.png"
    Image.new("RGB", (256, 256)).save(blank)
    pdq = PdqSignal.fromStr(PdqSignal.get_examples()[0])
    assert not pdq.compare_content(PhotoContent.fromPath(blank)).match


@pytest.mark.parametrize("signal_type", [PdqSignal, URLSignal, TrendQuerySignal])
def test_compare_content_it_cannot_read(signal_type: type[SignalType]) -> None:
    signal = signal_type.fromStr(signal_type.get_examples()[0])
    with pytest.raises(ValueError, match=f"Can't .* {signal_type.__name__} "):
        signal.compare_content(ContentType())


def test_compare_content_not_implemented() -> None:
    class AuthoredSignal(TrendQuerySignal):
        """Like a third-party type from before compare_content()"""

        compare_content = SignalType.compare_content

    signal = AuthoredSignal(TrendQuerySignal.get_examples()[0])
    with pytest.raises(NotImplementedError):
        signal.compare_content(TextContent.fromStr("Some text"))
