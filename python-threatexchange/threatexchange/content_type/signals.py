# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Content that is only known by its signals, and reading signals from any content.
"""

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


class SignalsContent(ContentType):
    """
    A piece of content that is only known by its signals, such as its hashes.

    It holds at most one signal of each type, and only of types whose index is
    queried with a signal. MatchesStr types are queried with text instead, so
    for those use the content that has the text, such as TextContent.

    This isn't a type to configure: no signal type lists it in
    get_content_types(), and it isn't one of the CLI's content types.
    """

    def __init__(self, signals: t.Iterable[SignalType]) -> None:
        by_type: t.Dict[t.Type[SignalType], SignalType] = {}
        for signal in signals:
            signal_type = type(signal)
            name = signal_type.get_name()
            if issubclass(signal_type, MatchesStr):
                raise ValueError(
                    f"{name} is matched against text: use content with the text instead"
                )
            if signal_type in by_type:
                raise ValueError(
                    f"More than one {name} signal: pass at most one of each type"
                )
            by_type[signal_type] = signal
        self.signals: t.Mapping[t.Type[SignalType], SignalType] = by_type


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
        signal = content.signals.get(signal_type)
        return "" if signal is None else str(signal)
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
