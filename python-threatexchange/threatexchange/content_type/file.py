#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the file content type.
"""

import logging
from pathlib import Path
import typing as t

from PIL import Image

from .content_base import ContentType
from .photo import PhotoContent
from .video import VideoContent

logger = logging.getLogger(__name__)


class FileContent(ContentType):
    """
    Content type for general files, capable of routing to the appropriate
    specific content type (e.g., PhotoContent or VideoContent) based on file extension.
    """

    @classmethod
    def map_to_content_type(cls, file_path: Path) -> t.Type[ContentType]:
        """
        Return the content type for a supported file extension.

        Only GIF files are opened to distinguish static from animated images.
        Raises ValueError for an unsupported extension or a GIF read failure.
        """
        extension = file_path.suffix.lower()
        logger.info("Processing file: %s", file_path)
        logger.info("Detected file extension: %s", extension)
        content_type: t.Type[ContentType]

        if extension in {".jpg", ".jpeg", ".png"}:
            content_type = PhotoContent
        elif extension in {".mp4", ".avi", ".mov"}:
            content_type = VideoContent
        elif extension == ".gif":
            try:
                with Image.open(file_path) as img:
                    is_animated = getattr(img, "is_animated", False)
                    content_type = VideoContent if is_animated else PhotoContent
                    logger.info(
                        "File is %s GIF.", "an animated" if is_animated else "a static"
                    )
            except Exception as e:
                raise ValueError(f"Error processing GIF: {e}") from e
        else:
            raise ValueError(f"Unsupported file type: {extension}")

        logger.info("Content type set to: %s", content_type.__name__)
        return content_type
