#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the file content type.
"""

import logging
from pathlib import Path
import typing as t

from PIL import Image

from .content_base import ContentType, FileBackedContent
from .photo import PhotoContent, is_animated
from .video import VideoContent

logger = logging.getLogger(__name__)

_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif"}
_VIDEO_EXTENSIONS = {".mp4", ".avi", ".mov"}


class FileContent(FileBackedContent):
    """
    Content type for general files, capable of routing to the appropriate
    specific content type (e.g., PhotoContent or VideoContent).
    """

    @classmethod
    def fromPath(cls, path: Path) -> t.Self:
        return cls(path)

    def refine(self) -> FileBackedContent:
        """
        Return the file as a more specific content type, or self if there's none.

        The extension picks image or video. Images are opened with Pillow,
        so an animated one (e.g. a GIF) becomes a video.
        Raises ValueError for an image Pillow can't read.
        """
        extension = self.path.suffix.lower()
        logger.info("Processing file: %s", self.path)
        logger.info("Detected file extension: %s", extension)
        content: FileBackedContent = self

        if extension in _VIDEO_EXTENSIONS:
            content = VideoContent(self.path)
        elif extension in _IMAGE_EXTENSIONS:
            kind = extension[1:].upper()
            try:
                with Image.open(self.path) as img:
                    animated = is_animated(img)
            except Exception as e:
                raise ValueError(f"Error processing {kind}: {e}") from e
            logger.info(
                "File is %s %s.", "an animated" if animated else "a static", kind
            )
            content = VideoContent(self.path) if animated else PhotoContent(self.path)

        logger.info("Content type set to: %s", type(content).__name__)
        return content

    @classmethod
    def map_to_content_type(cls, file_path: Path) -> t.Type[ContentType]:
        """
        Return the specific content type for a file: see refine().

        Raises ValueError if there's none, or the file is missing or unreadable.
        """
        content_type = type(cls.fromPath(file_path).refine())
        if content_type is cls:
            raise ValueError(f"Unsupported file type: {file_path.suffix.lower()}")
        return content_type
