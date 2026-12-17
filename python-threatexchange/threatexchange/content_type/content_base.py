#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Abstraction for different content types.

This records all the valid signal types for a piece of content.
"""

from enum import Enum
import pathlib
import typing as t

from threatexchange import common


class ContentType:
    """
    A kind of content, such as photo or text.

    The class itself is the content type, and is used as a key everywhere
    (signal types, classifiers, config stores). An instance of a content
    type is one valid input of that type, such as one photo. Only subclasses
    of a backing base (FileBackedContent or StrBackedContent) can be
    instantiated.
    """

    def __init__(self) -> None:
        # The backing bases don't call this, so reaching it means the type
        # hasn't said how its instances hold their content.
        raise TypeError(
            f"{type(self).__name__} can't be instantiated: a content type "
            "needs a backing base (FileBackedContent or StrBackedContent) "
            "to have instances"
        )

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


class FileBackedContent(ContentType):
    """
    A content type whose instances are backed by a file on disk.

    The instance never deletes its file: the caller cleans up.
    """

    def __init__(self, path: pathlib.Path) -> None:
        if type(self) is FileBackedContent:
            raise TypeError(
                "FileBackedContent can't be instantiated: use a content type "
                "that inherits from it"
            )
        if not path.exists():
            raise ValueError(f"{path} does not exist")
        if not path.is_file():
            raise ValueError(f"{path} is not a file")
        self._validate(path)
        self._path = path

    @property
    def path(self) -> pathlib.Path:
        return self._path

    def read_bytes(self) -> bytes:
        return self._path.read_bytes()

    @classmethod
    def _validate(cls, path: pathlib.Path) -> None:
        """Raise ValueError if the existing file isn't valid for this type"""

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        assert isinstance(other, FileBackedContent)
        return self._path == other._path

    def __hash__(self) -> int:
        return hash((type(self), self._path))

    def __repr__(self) -> str:
        return f"{type(self).__name__}(path={str(self._path)!r})"


class StrBackedContent(ContentType):
    """A content type whose instances are backed by a string"""

    # The name of the value in __repr__, matching the subclass's accessor
    _value_name: t.ClassVar[str] = "value"

    def __init__(self, value: str) -> None:
        if type(self) is StrBackedContent:
            raise TypeError(
                "StrBackedContent can't be instantiated: use a content type "
                "that inherits from it"
            )
        if not isinstance(value, str):
            raise TypeError(
                f"{type(self).__name__} needs a str, not {type(value).__name__}"
            )
        self._validate(value)
        self._value = value

    @classmethod
    def _validate(cls, value: str) -> None:
        """Raise ValueError if the string isn't valid for this type"""

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        assert isinstance(other, StrBackedContent)
        return self._value == other._value

    def __hash__(self) -> int:
        return hash((type(self), self._value))

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._value_name}={self._value!r})"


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
