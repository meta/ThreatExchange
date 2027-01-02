# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Converts signal types that only have the string classmethods to SignalType2.

The CLI calls to_signal_type2() on the signal types of extensions as it loads
them, so the rest of it only handles SignalType2. Nothing else converts types.

Delete this file in 2.x.x, when SignalType requires what SignalType2 does.
"""

import typing as t

from threatexchange.content_type.content_base import ContentType, StrBackedContent
from threatexchange.signal_type.signal_base import (
    DerivedFromContent,
    MatchesStr,
    SignalComparisonResult,
    SignalType,
    SignalType2,
)


class SignalType1to2(SignalType2):
    """
    Implements the instance methods with a string and the string classmethods.

    Only to_signal_type2() should extend this. It puts this class before the
    signal type, so anything the type defines for instances of its own, such as
    a dataclass's __eq__(), isn't used on an instance that lacks its fields.
    """

    __slots__ = ()

    # The slot is on the class that to_signal_type2() makes: a class with slots
    # of its own can't be combined with a signal type that has some too.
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


def to_signal_type2(signal_type: t.Type[SignalType]) -> t.Type[SignalType2]:
    """
    Return signal_type if it's a SignalType2, else a subclass of it that is.

    Use the returned class everywhere in place of the original, and convert each
    type only once: the classes of two calls are different. To compare with a
    class that may be the original, such as one returned by an extension's own
    SignalExchangeAPI, use get_name(), which is the same for both.
    """
    if issubclass(signal_type, SignalType2):
        return signal_type
    return type(
        # Also what get_name() is made from by default
        signal_type.__name__,
        (SignalType1to2, signal_type),
        {"__slots__": ("_signal_str",), "__module__": signal_type.__module__},
    )
