#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the file content type.
"""

import logging
from pathlib import Path
import typing as t

from PIL import Image

from .content_base import ContentType, FileBackedContent, check_is_file
from .photo import PhotoContent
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
    def fromPath(cls, path: Path) -> "FileContent":
        check_is_file(path)
        return cls(path)

    def refine(self) -> FileBackedContent:
        """
        Return the file as a more specific content type.

        The extension picks image or video. Images are opened with Pillow,
        so an animated one (e.g. a GIF) becomes a video.
        Raises ValueError for an unsupported extension, or an image Pillow
        can't read.
        """
        path = self.path
        extension = path.suffix.lower()
        logger.info("Processing file: %s", path)
        logger.info("Detected file extension: %s", extension)
        content: FileBackedContent

        if extension in _VIDEO_EXTENSIONS:
            content = VideoContent.fromPath(path)
        elif extension in _IMAGE_EXTENSIONS:
            kind = extension[1:].upper()
            try:
                with Image.open(path) as img:
                    is_animated = getattr(img, "is_animated", False)
            except Exception as e:
                raise ValueError(f"Error processing {kind}: {e}") from e
            logger.info(
                "File is %s %s.", "an animated" if is_animated else "a static", kind
            )
            # Already probed, so skip PhotoContent.fromPath's second open
            content = VideoContent(path) if is_animated else PhotoContent(path)
        else:
            raise ValueError(f"Unsupported file type: {extension}")

        logger.info("Content type set to: %s", type(content).__name__)
        return content

    @classmethod
    def map_to_content_type(cls, file_path: Path) -> t.Type[ContentType]:
        """
        Return the content type for a file: see refine().

        Raises ValueError if the path isn't a file, or refine() fails.
        """
        return type(cls.fromPath(file_path).refine())
