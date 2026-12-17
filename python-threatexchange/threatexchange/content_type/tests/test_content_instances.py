# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

from PIL import Image
import pytest

from threatexchange.content_type.content_base import (
    ContentType,
    FileBackedContent,
    StrBackedContent,
)
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.probe import probe_file
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.video import VideoContent


def _still(path: Path, image_format: str = "PNG") -> Path:
    Image.new("RGB", (2, 2), "red").save(path, format=image_format)
    return path


def _animated(path: Path, image_format: str = "GIF") -> Path:
    with Image.new("RGB", (2, 2), "red") as first:
        with Image.new("RGB", (2, 2), "green") as second:
            first.save(path, format=image_format, save_all=True, append_images=[second])
    return path


def _not_image(path: Path) -> Path:
    # Pillow can't identify mp4 either; any unrecognized bytes behave the same
    path.write_bytes(b"\x00\x00\x00\x18ftypmp42 not really a video")
    return path


@pytest.mark.parametrize("image_format", ["PNG", "JPEG", "GIF", "BMP"])
def test_photo_from_still_image(tmp_path: Path, image_format: str) -> None:
    path = _still(tmp_path / "photo", image_format)
    photo = PhotoContent(path)
    assert photo.path == path
    assert photo.read_bytes() == path.read_bytes()
    assert type(photo).get_name() == "photo"
    assert issubclass(type(photo), PhotoContent)
    assert probe_file(path) is PhotoContent


@pytest.mark.parametrize("make", [_not_image, _animated, lambda p: _animated(p, "PNG")])
def test_photo_rejects_non_still(tmp_path: Path, make) -> None:
    path = make(tmp_path / "input")
    with pytest.raises(ValueError, match="not a still image"):
        PhotoContent(path)


@pytest.mark.parametrize("make", [_not_image, _animated, lambda p: _animated(p, "PNG")])
def test_video_from_non_still(tmp_path: Path, make) -> None:
    path = make(tmp_path / "input")
    video = VideoContent(path)
    assert video.path == path
    assert video.read_bytes() == path.read_bytes()
    assert type(video).get_name() == "video"
    assert probe_file(path) is VideoContent


def test_video_rejects_still_image(tmp_path: Path) -> None:
    path = _still(tmp_path / "still.gif", "GIF")
    with pytest.raises(ValueError, match="still image, not a video"):
        VideoContent(path)


@pytest.mark.parametrize("cls", [PhotoContent, VideoContent])
def test_file_backed_needs_existing_file(tmp_path: Path, cls) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        cls(tmp_path / "missing.png")
    with pytest.raises(ValueError, match="is not a file"):
        cls(tmp_path)


def test_file_backed_does_not_delete_file(tmp_path: Path) -> None:
    path = _still(tmp_path / "photo.png")
    photo = PhotoContent(path)
    del photo
    assert path.exists()


def test_file_backed_equality_and_repr(tmp_path: Path) -> None:
    path = _not_image(tmp_path / "a.mp4")
    other = _not_image(tmp_path / "b.mp4")
    assert VideoContent(path) == VideoContent(path)
    assert hash(VideoContent(path)) == hash(VideoContent(path))
    assert VideoContent(path) != VideoContent(other)
    assert repr(VideoContent(path)) == f"VideoContent(path={str(path)!r})"


def test_text() -> None:
    text = TextContent("hello")
    assert text.text == "hello"
    assert TextContent("").text == ""
    assert type(text).get_name() == "text"
    assert text == TextContent("hello")
    assert hash(text) == hash(TextContent("hello"))
    assert text != TextContent("world")
    assert repr(text) == "TextContent(text='hello')"


def test_text_needs_str() -> None:
    with pytest.raises(TypeError, match="needs a str, not bytes"):
        TextContent(b"hello")  # type: ignore[arg-type]


def test_different_types_are_not_equal(tmp_path: Path) -> None:
    class OtherText(StrBackedContent):
        pass

    assert TextContent("x") != OtherText("x")

    path = _not_image(tmp_path / "file")

    class OtherFile(FileBackedContent):
        pass

    assert VideoContent(path) != OtherFile(path)


class ThirdPartyContent(ContentType):
    """An extension type that hasn't opted in to instances"""


@pytest.mark.parametrize("cls", [ContentType, ThirdPartyContent])
def test_types_without_backing_cannot_be_instantiated(cls) -> None:
    with pytest.raises(TypeError, match="needs a backing base"):
        cls()
    # The class-level API still works
    assert cls.get_name()


def test_backing_bases_cannot_be_instantiated(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="FileBackedContent can't be instantiated"):
        FileBackedContent(_still(tmp_path / "photo.png"))
    with pytest.raises(TypeError, match="StrBackedContent can't be instantiated"):
        StrBackedContent("x")
