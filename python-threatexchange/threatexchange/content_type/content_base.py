#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Abstraction for different content types.

This records all the valid signal types for a piece of content.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
import pathlib
import typing as t

from threatexchange import common


class ContentType:
    """
    A kind of content, such as photo or text.

    The class itself is the content type, and is used as a key everywhere
    (signal types, classifiers, config stores). Types that inherit a backing
    base (FileBackedContent or StrBackedContent) also have instances, each
    one a valid input of that type.
    """

    @classmethod
    def get_name(cls) -> str:
        """The human-friendly display name"""
        return common.class_name_to_human_name(cls.__name__, "Content")

    @classmethod
    def extract_additional_content(
        cls, content_arg: str
    ) -> t.List[t.Tuple[t.Type["ContentType"], str]]:
        """
        Post-process/download content to find additional components

        Examples might be:
        * URL => download page content and return photo/video/text/URL snippets
        * File => Identify content based on file type and return appropriate snippets
        * Photo => run OCR and extract text
        * Video => break out photo thumbnail, close caption text, audio
        """
        return []


F = t.TypeVar("F", bound="FileBackedContent")
S = t.TypeVar("S", bound="StrBackedContent")


def check_is_file(path: pathlib.Path) -> None:
    """Raise ValueError unless path is an existing regular file"""
    if not path.is_file():
        raise ValueError(f"{path} is not a file")


@dataclass(frozen=True)
class FileBackedContent(ContentType, ABC):
    """
    A content type whose instances are backed by a file on disk.

    Make instances with fromPath(), which validates the file. The instance
    never deletes its file: the caller cleans up.
    """

    path: pathlib.Path

    @classmethod
    @abstractmethod
    def fromPath(cls: t.Type[F], path: pathlib.Path) -> F:
        """Return an instance for the file, or raise ValueError if it isn't valid"""

    def read_bytes(self) -> bytes:
        return self.path.read_bytes()


@dataclass(frozen=True)
class StrBackedContent(ContentType, ABC):
    """
    A content type whose instances are backed by a string.

    Make instances with fromStr(), which validates the string.
    """

    value: str

    @classmethod
    @abstractmethod
    def fromStr(cls: t.Type[S], value: str) -> S:
        """Return an instance for the string, or raise ValueError if it isn't valid"""


class RotationType(Enum):
    """
    Enum for 8 simple rotations of an image.
    Used to store all generated rotations of an image,
    whose algorithms don't have a native way to generate rotations during hashing.
    """

    ORIGINAL = "original"  # No rotation; the object is in its original orientation
    ROTATE90 = "rotate90"  # Rotates the object 90 degrees
    ROTATE180 = "rotate180"  # Rotates the object 180 degrees (half-turn)
    ROTATE270 = "rotate270"  # Rotates the object 270 degrees
    FLIPX = "flipx"  # Flip the object horizontally along the X-axis
    FLIPY = "flipy"  # Flip the object horizontally along the Y-axis
    FLIPPLUS1 = "flipplus1"  # Diagonal flip along the line y = x
    FLIPMINUS1 = "flipminus1"  # Diagonal flip along the line y = -x
