#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the text content type.
"""

import typing as t

from threatexchange.content_type.content_base import StrBackedContent


class TextContent(StrBackedContent):
    """
    Content that represents static blobs of text.

    Examples might be:
    * Posts
    * Profile descriptions
    * OCR from photos, if the text itself is the dominating element
      (i.e. a screenshot of a block of text)
    """

    @classmethod
    def fromStr(cls, value: str) -> t.Self:
        return cls(value)
