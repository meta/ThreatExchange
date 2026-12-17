#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the video content type.
"""

import pathlib

from threatexchange.content_type.content_base import FileBackedContent
from threatexchange.content_type.probe import is_still_photo


class VideoContent(FileBackedContent):
    """
    Content representing a sequence of images, giving the illusion of motion.

    Examples might be:
    * mp4
    * avi
    * gif animations

    An instance is backed by a file that isn't a still image. Pillow can't
    identify most video formats, so any file it can't open is accepted, as
    are animated images.
    """

    @classmethod
    def _validate(cls, path: pathlib.Path) -> None:
        if is_still_photo(path):
            raise ValueError(f"{path} is a still image, not a video")
