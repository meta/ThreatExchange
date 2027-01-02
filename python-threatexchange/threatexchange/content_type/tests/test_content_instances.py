# Copyright (c) Meta Platforms, Inc. and affiliates.

from pathlib import Path

from PIL import Image
import pytest

from threatexchange.content_type.content_base import (
    FileBackedContent,
    StrBackedContent,
)
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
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
    photo = PhotoContent.fromPath(path)
    assert photo.path == path
    assert photo.read_bytes() == path.read_bytes()
    assert type(photo).get_name() == "photo"
    assert issubclass(type(photo), PhotoContent)


def test_photo_rejects_non_image(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="is not an image"):
        PhotoContent.fromPath(_not_image(tmp_path / "input"))


@pytest.mark.parametrize("image_format", ["GIF", "PNG"])
def test_photo_rejects_animated(tmp_path: Path, image_format: str) -> None:
    path = _animated(tmp_path / "input", image_format)
    with pytest.raises(ValueError, match="is animated"):
        PhotoContent.fromPath(path)


@pytest.mark.parametrize("make", [_not_image, _animated, _still])
def test_video_accepts_any_file(tmp_path: Path, make) -> None:
    path = make(tmp_path / "input")
    video = VideoContent.fromPath(path)
    assert video.path == path
    assert video.read_bytes() == path.read_bytes()
    assert type(video).get_name() == "video"


@pytest.mark.parametrize("cls", [PhotoContent, VideoContent, FileContent])
def test_file_backed_needs_existing_file(tmp_path: Path, cls) -> None:
    with pytest.raises(ValueError, match="is not a file"):
        cls.fromPath(tmp_path / "missing.png")
    with pytest.raises(ValueError, match="is not a file"):
        cls.fromPath(tmp_path)
    with pytest.raises(ValueError, match="is not a file"):
        cls(tmp_path)


def test_file_backed_does_not_delete_file(tmp_path: Path) -> None:
    path = _still(tmp_path / "photo.png")
    photo = PhotoContent.fromPath(path)
    del photo
    assert path.exists()


def test_file_backed_equality_and_repr(tmp_path: Path) -> None:
    path = _not_image(tmp_path / "a.mp4")
    other = _not_image(tmp_path / "b.mp4")
    assert VideoContent.fromPath(path) == VideoContent.fromPath(path)
    assert hash(VideoContent.fromPath(path)) == hash(VideoContent.fromPath(path))
    assert VideoContent.fromPath(path) != VideoContent.fromPath(other)
    assert VideoContent.fromPath(path) != FileContent.fromPath(path)
    assert repr(VideoContent.fromPath(path)) == f"VideoContent(path={path!r})"


def test_text() -> None:
    text = TextContent.fromStr("hello")
    assert text.value == "hello"
    assert TextContent.fromStr("").value == ""
    assert type(text).get_name() == "text"
    assert text == TextContent.fromStr("hello")
    assert hash(text) == hash(TextContent.fromStr("hello"))
    assert text != TextContent.fromStr("world")
    assert repr(text) == "TextContent(value='hello')"


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com/a?b=c#d",
        "HTTP://Example.com",
        "http://localhost:5000",
        "http://1.2.3.4/",
        "https://[::1]/a",
        "https://münchen.de/ü",
        "www.facebook.com",
        "example.com:80/a",
        "localhost:5000",
        "example.com?next=https://example.com",
    ],
)
def test_url(value: str) -> None:
    url = URLContent.fromStr(value)
    assert url.value == value
    assert type(url).get_name() == "url"
    assert url == URLContent.fromStr(f" {value}\n")
    assert hash(url) == hash(URLContent.fromStr(value))
    assert url != URLContent.fromStr("https://example.com/other")
    assert url != TextContent.fromStr(value)
    assert repr(url) == f"URLContent(value={value!r})"


@pytest.mark.parametrize(
    "value, error",
    [
        ("", "Not an http"),
        (" \n", "Not an http"),
        ("hello", "Not an http"),
        ("mailto:a@example.com", "Not an http"),
        ("mailto://a@example.com", "Not an http"),
        ("a@example.com", "Not an http"),
        ("tel:911", "Not an http"),
        ("example.com:port", "Not an http"),
        ("ftp://example.com/a", "Not an http"),
        ("javascript:alert(1)", "Not an http"),
        ("http:example.com", "Not an http"),
        ("https://exa mple.com", "must not contain whitespace"),
        ("https://example.com/\na", "must not contain whitespace"),
        ("https://", "No host"),
        ("https:///path", "No host"),
        ("http://:80", "No host"),
        ("https://*.com", "invalid label"),
        ("https://example.com:port", "Failed to parse"),
        ("https://example.com:99999", "Failed to parse"),
        ("https://[::1", "Failed to parse"),
    ],
)
def test_url_rejects_malformed(value: str, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        URLContent.fromStr(value)


@pytest.mark.parametrize(
    "value, normalized",
    [
        ("google.com", "google.com"),
        ("www.google.com", "google.com"),
        ("https://google.com", "google.com"),
        ("HTTP://WWW.Google.com:80/#top", "google.com"),
        ("google.com:443/", "google.com"),
        ("google.com:8080", "google.com:8080"),
        ("mail.google.com", "mail.google.com"),
        ("www.com", "www.com"),
        ("google.com/Path/?q=A#top", "google.com/Path?q=A"),
        # The host is evil.com, and what's before it isn't dropped
        ("https://google.com@evil.com", "google.com@evil.com"),
        # www. comes off the host even with userinfo in front of it,
        # and the userinfo itself is kept
        ("https://user@www.example.com/", "user@example.com"),
        ("https://user@example.com/", "user@example.com"),
        # A trailing dot is the same host
        ("https://example.com./", "example.com"),
        ("https://www.example.com./", "example.com"),
        ("https://example.com.:8080/", "example.com:8080"),
    ],
)
def test_url_normalized(value: str, normalized: str) -> None:
    url = URLContent.fromStr(value)
    assert url.value == value
    assert url.normalized() == normalized


def test_backing_bases_are_abstract(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="abstract"):
        FileBackedContent(_still(tmp_path / "photo.png"))  # type: ignore[abstract]
    with pytest.raises(TypeError, match="abstract"):
        StrBackedContent("x")  # type: ignore[abstract]


@pytest.mark.parametrize(
    "name, make, expected",
    [
        ("a.png", _still, PhotoContent),
        ("a.JPG", lambda p: _still(p, "JPEG"), PhotoContent),
        ("a.gif", lambda p: _still(p, "GIF"), PhotoContent),
        ("a.gif", _animated, VideoContent),
        ("a.png", lambda p: _animated(p, "PNG"), VideoContent),
        ("a.mp4", _not_image, VideoContent),
    ],
)
def test_file_refine(tmp_path: Path, name: str, make, expected) -> None:
    path = make(tmp_path / name)
    refined = FileContent.fromPath(path).refine()
    assert refined == expected(path)
    assert FileContent.map_to_content_type(path) is expected


def test_file_refine_unsupported_returns_self(tmp_path: Path) -> None:
    content = FileContent.fromPath(_not_image(tmp_path / "a.txt"))
    assert content.refine() is content
    with pytest.raises(ValueError, match="Unsupported file type: .txt"):
        FileContent.map_to_content_type(content.path)


def test_file_refine_unreadable_image(tmp_path: Path) -> None:
    content = FileContent.fromPath(_not_image(tmp_path / "a.png"))
    with pytest.raises(ValueError, match="Error processing PNG"):
        content.refine()


def test_multi_picture_jpeg_is_a_photo(tmp_path: Path) -> None:
    # Phones write these as .jpg. Pillow says they are animated
    path = _animated(tmp_path / "a.jpg", "MPO")
    assert FileContent.fromPath(path).refine() == PhotoContent.fromPath(path)


def test_map_to_content_type_needs_a_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="is not a file"):
        FileContent.map_to_content_type(tmp_path / "missing.png")
