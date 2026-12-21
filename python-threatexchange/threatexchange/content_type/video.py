#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the video content type.
"""

import pathlib
import typing as t

from threatexchange.content_type.content_base import FileBackedContent


class VideoContent(FileBackedContent):
    """
    Content representing a sequence of images, giving the illusion of motion.

    Examples might be:
    * mp4
    * avi
    * gif animations
    """

    @classmethod
    def fromPath(cls, path: pathlib.Path) -> t.Self:
        return cls(path)
