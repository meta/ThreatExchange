#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the photo content type.
"""

from PIL import Image, UnidentifiedImageError
from pathlib import Path
import io
import typing as t

from .content_base import FileBackedContent, RotationType
from threatexchange.content_type.preprocess import unletterboxing


def is_animated(image: Image.Image) -> bool:
    """
    Whether an opened image is an animation.

    Pillow also calls MPO animated, but that's a JPEG with extra stills (e.g.
    a depth map), which many phones write as .jpg.
    """
    return image.format != "MPO" and getattr(image, "is_animated", False)


class PhotoContent(FileBackedContent):
    """
    Content that contains static visual imagery.

    Examples might be:
      * jpeg
      * png
      * gif (non-animated)
      * frames from videos
      * thumbnails of videos

    An instance is backed by a file that Pillow can open and that isn't
    animated.
    """

    @classmethod
    def fromPath(cls, path: Path) -> t.Self:
        content = cls(path)
        try:
            with Image.open(path) as img:
                if is_animated(img):
                    raise ValueError(f"{path} is animated, not a still image")
        except UnidentifiedImageError as e:
            raise ValueError(f"{path} is not an image: {e}") from e
        return content

    @classmethod
    def rotate_image(cls, image_data: bytes, angle: float) -> bytes:
        """
        Rotate an image by a given angle.
        """
        with Image.open(io.BytesIO(image_data)) as img:
            rotated_img = img.rotate(angle, expand=True)
            with io.BytesIO() as buffer:
                rotated_img.save(buffer, format=img.format)
                return buffer.getvalue()

    @classmethod
    def _transpose_image(cls, image_data: bytes, method: Image.Transpose) -> bytes:
        with Image.open(io.BytesIO(image_data)) as img:
            flipped_img = img.transpose(method)
            with io.BytesIO() as buffer:
                flipped_img.save(buffer, format=img.format)
                return buffer.getvalue()

    @classmethod
    def flip_x(cls, image_data: bytes) -> bytes:
        """
        Flip the image horizontally along the X-axis.
        """
        return cls._transpose_image(image_data, Image.Transpose.FLIP_TOP_BOTTOM)

    @classmethod
    def flip_y(cls, image_data: bytes) -> bytes:
        """
        Flip the image vertically along the Y-axis.
        """
        return cls._transpose_image(image_data, Image.Transpose.FLIP_LEFT_RIGHT)

    @classmethod
    def flip_plus1(cls, image_data: bytes) -> bytes:
        """
        Flip the image diagonally along the line y = x.
        """
        return cls._transpose_image(image_data, Image.Transpose.TRANSPOSE)

    @classmethod
    def flip_minus1(cls, image_data: bytes) -> bytes:
        """
        Flip the image diagonally along the line y = -x.
        """
        return cls._transpose_image(image_data, Image.Transpose.TRANSVERSE)

    @classmethod
    def all_simple_rotations(cls, image_data: bytes) -> t.Dict[RotationType, bytes]:
        """
        Generate the 8 naive rotations of an image.

        This can be helpful for testing.
        And for image algorithms that don't have a native way to generate rotations during hashing,
        this can be a way to brute force rotations.
        """
        rotations = {
            RotationType.ORIGINAL: image_data,
            RotationType.ROTATE90: cls.rotate_image(image_data, 90),
            RotationType.ROTATE180: cls.rotate_image(image_data, 180),
            RotationType.ROTATE270: cls.rotate_image(image_data, 270),
            RotationType.FLIPX: cls.flip_x(image_data),
            RotationType.FLIPY: cls.flip_y(image_data),
            RotationType.FLIPPLUS1: cls.flip_plus1(image_data),
            RotationType.FLIPMINUS1: cls.flip_minus1(image_data),
        }
        return rotations

    @classmethod
    def unletterbox(cls, file_path: Path, black_threshold: int = 0) -> bytes:
        """
        Remove black letterbox borders from the sides and top of the image based on the specified black_threshold.
        Returns the cleaned image as raw bytes.
        """
        with file_path.open("rb") as file:
            with Image.open(file) as image:
                img = image.convert("RGB")
                top = unletterboxing.detect_top_border(img, black_threshold)
                bottom = unletterboxing.detect_bottom_border(img, black_threshold)
                left = unletterboxing.detect_left_border(img, black_threshold)
                right = unletterboxing.detect_right_border(img, black_threshold)

                width, height = image.size
                if left + right >= width or top + bottom >= height:
                    file.seek(0)
                    return file.read()
                cropped_img = image.crop((left, top, width - right, height - bottom))

                with io.BytesIO() as buffer:
                    cropped_img.save(buffer, format=image.format)
                    return buffer.getvalue()
