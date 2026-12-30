# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Content that is only known by its signals, and reading signals from any content.
"""

from dataclasses import dataclass
import types
import typing as t

from threatexchange.content_type.content_base import (
    ContentType,
    FileBackedContent,
    StrBackedContent,
)
from threatexchange.signal_type.signal_base import (
    FileHasher,
    MatchesStr,
    SignalType,
    TextHasher,
)


@dataclass(frozen=True)
class SignalsContent(ContentType):
    """
    A piece of content that is only known by its signals, such as its hashes.

    It holds at most one signal of each type. MatchesStr types hold the text
    to match, as get_signal() returns for other content.

    The caller validates the signals (SignalType.validate_signal_str()). It
    isn't done here because that can change the value, and the text for a
    MatchesStr type isn't always a valid signal.

    This isn't a type to configure: no signal type lists it in
    get_content_types(), and it isn't one of the CLI's content types.
    """

    signals: t.Mapping[t.Type[SignalType], str]

    def __post_init__(self) -> None:
        for signal_type, signal in self.signals.items():
            if not signal:
                raise ValueError(f"Empty {signal_type.get_name()} signal")
        # A read-only copy, so changes to the caller's dict don't show up here
        object.__setattr__(self, "signals", types.MappingProxyType(dict(self.signals)))

    def __hash__(self) -> int:
        # The generated one would fail, because mappings aren't hashable
        return hash(frozenset(self.signals.items()))

    def __reduce__(self) -> t.Tuple[t.Any, ...]:
        # For pickle and copy, which don't support MappingProxyType
        return type(self), (dict(self.signals),)


def get_signal(signal_type: t.Type[SignalType], content: ContentType) -> str:
    """
    Return the content's signal of this type, for querying the type's index.

    For MatchesStr types that's the text itself, not a hash of it. It's empty
    if the content has no signal of this type, for example a photo below the
    PDQ quality threshold.

    The caller picks signal types that apply to the content. Raises ValueError
    for one that can't read this kind of content at all.
    """
    if isinstance(content, SignalsContent):
        return content.signals.get(signal_type, "")
    if isinstance(content, StrBackedContent):
        if issubclass(signal_type, MatchesStr):
            return content.value
        if issubclass(signal_type, TextHasher):
            return signal_type.hash_from_str(content.value)
    elif isinstance(content, FileBackedContent):
        if issubclass(signal_type, FileHasher):
            return signal_type.hash_from_file(content.path)
    raise ValueError(
        f"Can't read a {signal_type.get_name()} signal"
        f" from {content.get_name()} content"
    )
