# Copyright (c) Meta Platforms, Inc. and affiliates.

import copy
import dataclasses
from pathlib import Path
import pickle
import random
import typing as t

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
from threatexchange.signal_type.url import URLSignal
from threatexchange.signal_type.url_md5 import UrlMD5Signal

MD5 = "a" * 32
PDQ = "0f" * 32


def test_signals_content() -> None:
    content = SignalsContent({VideoMD5Signal: MD5, PdqSignal: PDQ})
    assert content.signals == {VideoMD5Signal: MD5, PdqSignal: PDQ}
    assert content.get_name() == "signals"
    # The order doesn't matter
    same = SignalsContent({PdqSignal: PDQ, VideoMD5Signal: MD5})
    assert content == same
    assert hash(content) == hash(same)
    assert content != SignalsContent({VideoMD5Signal: MD5})


def test_signals_content_is_read_only() -> None:
    signals: t.Dict[t.Type[SignalType], str] = {VideoMD5Signal: MD5}
    content = SignalsContent(signals)
    signals[PdqSignal] = PDQ
    assert content.signals == {VideoMD5Signal: MD5}
    with pytest.raises(TypeError):
        content.signals[PdqSignal] = PDQ  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        content.signals = signals  # type: ignore[misc]


def test_signals_content_can_be_pickled_and_copied() -> None:
    content = SignalsContent({VideoMD5Signal: MD5, PdqSignal: PDQ})
    for other in (pickle.loads(pickle.dumps(content)), copy.deepcopy(content)):
        assert other == content
        with pytest.raises(TypeError):
            other.signals[PdqSignal] = PDQ  # type: ignore[index]


def test_signals_content_rejects_empty_signal() -> None:
    with pytest.raises(ValueError, match="Empty pdq signal"):
        SignalsContent({VideoMD5Signal: MD5, PdqSignal: ""})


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
    content = SignalsContent({VideoMD5Signal: MD5, RawTextSignal: "Some text"})
    assert get_signal(VideoMD5Signal, content) == MD5
    assert get_signal(RawTextSignal, content) == "Some text"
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
