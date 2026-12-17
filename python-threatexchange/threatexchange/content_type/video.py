#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the video content type.
"""

import pathlib

from threatexchange.content_type.content_base import FileBackedContent, check_is_file


class VideoContent(FileBackedContent):
    """
    Content representing a sequence of images, giving the illusion of motion.

    Examples might be:
    * mp4
    * avi
    * gif animations
    """

    @classmethod
    def fromPath(cls, path: pathlib.Path) -> "VideoContent":
        check_is_file(path)
        return cls(path)
