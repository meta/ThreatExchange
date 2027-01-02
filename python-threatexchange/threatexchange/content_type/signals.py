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

    It holds at most one signal of each type, and any type can be held. A signal
    only stands for itself: a RawTextSignal isn't the text it was made from, so
    other types that match text aren't checked against it.

    This isn't a type to configure: no signal type lists it in
    get_content_types(), and it isn't one of the CLI's content types.

    The signals are keyed by their type's get_name(). The class of a signal
    isn't always the signal type itself: see SignalType.fromStr().
    """

    def __init__(self, signals: t.Iterable[SignalType]) -> None:
        by_name: t.Dict[str, SignalType] = {}
        for signal in signals:
            name = signal.get_name()
            if name in by_name:
                raise ValueError(
                    f"More than one {name} signal: pass at most one of each type"
                )
            by_name[name] = signal
        self.signals: t.Mapping[str, SignalType] = by_name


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
        signal = content.signals.get(signal_type.get_name())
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
