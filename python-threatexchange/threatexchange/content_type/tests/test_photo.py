# Copyright (c) Meta Platforms, Inc. and affiliates.

import io
from pathlib import Path

import pytest
from PIL import Image
from PIL.PngImagePlugin import PngInfo

from threatexchange.content_type.content_base import RotationType
from threatexchange.content_type.photo import PhotoContent


@pytest.mark.parametrize("image_format", ["PNG", "BMP", "TIFF", "GIF"])
@pytest.mark.parametrize(
    "reflection, size, order",
    [
        ("flip_x", (3, 2), (3, 4, 5, 0, 1, 2)),
        ("flip_y", (3, 2), (2, 1, 0, 5, 4, 3)),
        ("flip_plus1", (2, 3), (0, 3, 1, 4, 2, 5)),
        ("flip_minus1", (2, 3), (5, 2, 4, 1, 3, 0)),
    ],
)
def test_reflections_preserve_pixels_and_format(image_format, reflection, size, order):
    pixels = [
        (255, 0, 0),
        (0, 255, 0),
        (0, 0, 255),
        (255, 255, 0),
        (0, 255, 255),
        (255, 0, 255),
    ]
    image = Image.new("RGB", (3, 2))
    image.putdata(pixels)
    with io.BytesIO() as buffer:
        image.save(buffer, format=image_format)
        image_data = buffer.getvalue()

    result = getattr(PhotoContent, reflection)(image_data)
    with Image.open(io.BytesIO(result)) as reflected:
        assert reflected.format == image_format
        assert reflected.size == size
        actual = reflected.convert("RGB")
        assert [
            actual.getpixel((x, y)) for y in range(size[1]) for x in range(size[0])
        ] == [pixels[index] for index in order]

    rotations = PhotoContent.all_simple_rotations(image_data)
    assert list(rotations) == list(RotationType)
    assert rotations[RotationType.ORIGINAL] is image_data


@pytest.mark.parametrize("image_format", ["PNG", "BMP", "TIFF", "GIF"])
@pytest.mark.parametrize("level, threshold", [(0, 0), (10, 15), (15, 15)])
def test_unletterbox_preserves_all_dark_bytes(
    tmp_path: Path, image_format: str, level: int, threshold: int
) -> None:
    path = tmp_path / "dark"
    metadata = PngInfo()
    metadata.add_text("test", "preserve original bytes")
    Image.new("RGB", (64, 64), (level, level, level)).save(
        path, format=image_format, pnginfo=metadata
    )
    original = path.read_bytes()

    assert PhotoContent.unletterbox(path, threshold) == original
    assert path.read_bytes() == original


@pytest.mark.parametrize("image_format", ["PNG", "BMP", "TIFF", "GIF"])
def test_unletterbox_crops_pixels_above_threshold(
    tmp_path: Path, image_format: str
) -> None:
    path = tmp_path / "bordered"
    image = Image.new("RGB", (7, 6), (15, 15, 15))
    image.paste(Image.new("RGB", (4, 3), (16, 15, 15)), (2, 1))
    image.save(path, format=image_format)
    original = path.read_bytes()

    result = PhotoContent.unletterbox(path, black_threshold=15)

    with Image.open(io.BytesIO(result)) as cropped:
        assert cropped.format == image_format
        assert cropped.size == (4, 3)
        assert cropped.convert("RGB").tobytes() == bytes([16, 15, 15]) * 12
    assert path.read_bytes() == original
