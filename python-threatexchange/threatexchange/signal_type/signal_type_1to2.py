# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Compatibility for signal types that only have the string classmethods.

In 2.x.x, every SignalType must implement fromStr() and __str__(), and this file
and its use in SignalType.fromStr() will be deleted.

Until then, SignalType.fromStr() falls back to string_backed_type(), so that
callers can use instances of any signal type, including those of extensions
written before instances existed.
"""

import functools
import typing as t
import warnings

from threatexchange.content_type.content_base import ContentType, StrBackedContent
from threatexchange.signal_type.signal_base import (
    DerivedFromContent,
    MatchesStr,
    SignalComparisonResult,
    SignalType,
)


class SignalType1to2(SignalType):
    """
    Implements the instance methods with a string and the string classmethods.

    Not for use as a base class: implement the instance methods instead. Only
    string_backed_type() should extend this. It puts this class before the
    signal type, so anything the type defines for instances of its own, such as
    a dataclass's __eq__(), isn't used on an instance that lacks its fields.
    """

    __slots__ = ()

    # The slot is on the generated class: a class with slots of its own can't be
    # combined with a signal type that has some too.
    _signal_str: str

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        # Skips __init__(), since its arguments aren't known, and __setattr__(),
        # which raises for frozen dataclasses
        ret = cls.__new__(cls)
        object.__setattr__(ret, "_signal_str", cls.validate_signal_str(signal_str))
        return ret

    def compare_content(self, content: ContentType) -> SignalComparisonResult:
        if isinstance(self, DerivedFromContent) or not isinstance(self, MatchesStr):
            return super().compare_content(content)
        if not isinstance(content, StrBackedContent):
            raise ValueError(
                f"Can't compare {type(self).__name__} to {content.get_name()} content"
            )
        return self.matches_str(str(self), content.value)

    def __str__(self) -> str:
        return self._signal_str

    def __repr__(self) -> str:
        return f"{type(self).__name__}.fromStr({self._signal_str!r})"

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return str(self) == str(other)

    def __hash__(self) -> int:
        return hash(self._signal_str)


def needs_string_backed_type(signal_type: t.Type[SignalType]) -> bool:
    """Whether a signal type doesn't implement fromStr(), so it uses the fallback"""
    return getattr(signal_type.fromStr, "__func__") is getattr(
        SignalType.fromStr, "__func__"
    )


@functools.cache
def string_backed_type(signal_type: t.Type[SignalType]) -> t.Type[SignalType]:
    """
    A subclass of signal_type that implements the instance methods.

    There's only one for each signal type, so the types of two instances are the
    same. They aren't signal_type itself, though.
    """
    warnings.warn(
        f"{signal_type.__name__} doesn't implement fromStr() and __str__(), "
        "which will be required in threatexchange 2.x.x",
        DeprecationWarning,
        stacklevel=3,
    )
    return type(
        # Also what get_name() is made from by default
        signal_type.__name__,
        (SignalType1to2, signal_type),
        {"__slots__": ("_signal_str",), "__module__": signal_type.__module__},
    )
