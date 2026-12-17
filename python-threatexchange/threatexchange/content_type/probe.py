# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Tell photos from videos by opening the file with Pillow.

Constructor validation (PhotoContent, VideoContent) and file routing share
this check, so they can't disagree about a file.
"""

import pathlib
import typing as t

from PIL import Image, UnidentifiedImageError

from threatexchange.content_type.content_base import ContentType


def is_still_photo(path: pathlib.Path) -> bool:
    """
    True if Pillow can open the file and it isn't animated.

    Pillow can't positively identify video formats like mp4, so anything it
    can't open counts as not a still photo, as do animated images (GIF, APNG,
    WebP).
    """
    try:
        with Image.open(path) as img:
            return not getattr(img, "is_animated", False)
    except UnidentifiedImageError:
        return False


def probe_file(path: pathlib.Path) -> t.Type[ContentType]:
    """Return PhotoContent or VideoContent for an existing file"""
    # Imported here because photo.py and video.py import this module
    from threatexchange.content_type.photo import PhotoContent
    from threatexchange.content_type.video import VideoContent

    return PhotoContent if is_still_photo(path) else VideoContent
