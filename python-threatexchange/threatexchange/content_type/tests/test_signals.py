# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path
import random

from PIL import Image
import pytest

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.signals import SignalsContent, get_signal
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.trend_query import TrendQuerySignal
from threatexchange.signal_type.url import URLSignal
from threatexchange.signal_type.url_md5 import UrlMD5Signal

MD5 = "a" * 32
PDQ = "0f" * 32


def test_signals_content() -> None:
    md5, pdq = VideoMD5Signal.fromStr(MD5), PdqSignal.fromStr(PDQ)
    # Any iterable
    content = SignalsContent(s for s in [md5, pdq])
    assert content.signals == {"video_md5": md5, "pdq": pdq}
    assert content.get_name() == "signals"
    assert SignalsContent([]).signals == {}


def test_signals_content_rejects_repeated_type() -> None:
    with pytest.raises(ValueError, match="More than one video_md5 signal"):
        SignalsContent([VideoMD5Signal.fromStr(MD5), VideoMD5Signal.fromStr("b" * 32)])


@pytest.mark.parametrize("signal_type", [RawTextSignal, TrendQuerySignal, URLSignal])
def test_signals_content_holds_types_matched_against_text(
    signal_type: type[SignalType],
) -> None:
    signal = signal_type.fromStr(signal_type.get_examples()[0])
    content = SignalsContent([signal])
    assert content.signals == {signal_type.get_name(): signal}
    assert get_signal(signal_type, content) == str(signal)


def test_get_signal_from_text() -> None:
    # The text as it is, though the signal itself would be stripped
    assert get_signal(RawTextSignal, TextContent.fromStr(" Some text\n")) == (
        " Some text\n"
    )


def test_get_signal_from_url() -> None:
    url = "https://example.invalid/a"
    content = URLContent.fromStr(url)
    assert get_signal(URLSignal, content) == url
    assert get_signal(UrlMD5Signal, content) == UrlMD5Signal.hash_from_str(url)


def test_get_signal_from_photo(tmp_path: Path) -> None:
    photo = tmp_path / "photo.png"
    pixels = random.Random(0).randbytes(16 * 16 * 3)
    Image.frombytes("RGB", (16, 16), pixels).resize((256, 256)).save(photo)
    signal = get_signal(PdqSignal, PhotoContent.fromPath(photo))
    assert signal
    assert signal == PdqSignal.hash_from_file(photo)

    # Below the PDQ quality threshold
    blank = tmp_path / "blank.png"
    Image.new("RGB", (256, 256)).save(blank)
    assert get_signal(PdqSignal, PhotoContent.fromPath(blank)) == ""


def test_get_signal_from_signals() -> None:
    content = SignalsContent([VideoMD5Signal.fromStr(MD5)])
    assert get_signal(VideoMD5Signal, content) == MD5
    assert get_signal(PdqSignal, content) == ""


def test_get_signal_that_does_not_apply(tmp_path: Path) -> None:
    photo = tmp_path / "photo.png"
    Image.new("RGB", (2, 2)).save(photo)
    with pytest.raises(ValueError, match="a pdq signal from text content"):
        get_signal(PdqSignal, TextContent.fromStr("Some text"))
    with pytest.raises(ValueError, match="a raw_text signal from photo content"):
        get_signal(RawTextSignal, PhotoContent.fromPath(photo))
    with pytest.raises(ValueError, match="a pdq signal from content"):
        get_signal(PdqSignal, ContentType())
