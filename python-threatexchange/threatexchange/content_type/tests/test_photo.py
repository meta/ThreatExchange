# Copyright (c) Meta Platforms, Inc. and affiliates.

import io

import pytest
from PIL import Image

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
