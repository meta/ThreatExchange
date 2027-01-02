# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import dataclass
import pathlib
import typing as t

import pytest

from threatexchange.cli.tests.fake_string_only_extension import (
    ContainsSignal,
    LowerSignal,
)
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.signals import SignalsContent, get_signal
from threatexchange.content_type.text import TextContent
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.signal_base import (
    FileHasher,
    SignalType,
    SignalType2,
    SimpleSignalType,
    TrivialSignalTypeIndex,
)
from threatexchange.signal_type.signal_type_1to2 import (
    to_signal_type2,
)
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
)

# Once, as the CLI does: each call makes another class
Lower2 = to_signal_type2(LowerSignal)
Contains2 = to_signal_type2(ContainsSignal)


class TestLowerSignal(SignalTypeAutoTest):
    TYPE = Lower2

    def get_validate_hash_cases(self):
        return ["a", (" a ", "a"), ("", ValueError)]

    def get_compare_hash_cases(self):
        return [("a", "a"), ("a", "b", False)]


class TestContainsSignal(SignalTypeAutoTest):
    TYPE = Contains2

    def get_validate_hash_cases(self):
        return ["a", ("", ValueError)]

    def get_matches_str_cases(self):
        return [("b", "abc"), ("d", "abc", False)]


class _FileSignal(SimpleSignalType, FileHasher):
    """Every base has empty __slots__, so a subclass can have no __dict__"""

    __slots__ = ()

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [FileContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[SignalTypeIndex]:
        return TrivialSignalTypeIndex

    @classmethod
    def hash_from_file(cls, file: pathlib.Path) -> str:
        return file.read_text()

    @staticmethod
    def get_examples() -> t.List[str]:
        return ["a"]


class _SlotsSignal(_FileSignal):
    __slots__ = ("field",)


class _InitSignal(_FileSignal):
    def __init__(self, field: str) -> None:
        self.field = field

    def __str__(self) -> str:
        return self.field


@dataclass(frozen=True)
class _FrozenSignal(_FileSignal):
    field: str


@dataclass(frozen=True, slots=True)
class _FrozenSlotsSignal(_FileSignal):
    field: str


@pytest.mark.parametrize(
    "original",
    [_FileSignal, _SlotsSignal, _InitSignal, _FrozenSignal, _FrozenSlotsSignal],
)
def test_class_shapes(original: t.Type[SignalType], tmp_path: pathlib.Path) -> None:
    """Whatever the type defines for its own instances doesn't get in the way"""
    signal_type = to_signal_type2(original)
    a = signal_type.fromStr(" a ")
    assert type(a) is signal_type
    assert str(a) == "a"
    assert repr(a) == f"{signal_type.__name__}.fromStr('a')"
    assert a == signal_type.fromStr("a")
    assert a != signal_type.fromStr("b")
    assert len({a, signal_type.fromStr("a")}) == 1
    file = tmp_path / "a.txt"
    file.write_text("a")
    assert a.compare_content(FileContent.fromPath(file)).match


def test_converted_type() -> None:
    assert issubclass(Lower2, LowerSignal)
    assert Lower2.get_name() == LowerSignal.get_name()
    assert Lower2.__name__ == "LowerSignal"
    # The original is untouched
    with pytest.raises(NotImplementedError):
        LowerSignal.fromStr("a")
    # Lookups work with either class
    content = SignalsContent([Lower2.fromStr("a")])
    assert get_signal(Lower2, content) == get_signal(LowerSignal, content) == "a"


def test_signal_type2_is_not_converted() -> None:
    assert to_signal_type2(PdqSignal) is PdqSignal
    assert to_signal_type2(Lower2) is Lower2


def test_from_content() -> None:
    assert issubclass(Lower2, LowerSignal)  # For typing
    signal = Lower2.fromContent(TextContent.fromStr("Some Text"))
    assert type(signal) is Lower2
    assert str(signal) == "some text"
    assert Lower2.fromContent(TextContent.fromStr(" ")) is None


def test_compare_content_it_cannot_read(tmp_path: pathlib.Path) -> None:
    file = tmp_path / "a.txt"
    file.write_text("needle")
    with pytest.raises(ValueError, match="Can't compare ContainsSignal to file"):
        Contains2.fromStr("needle").compare_content(FileContent.fromPath(file))


def test_signal_type2_requires_instance_methods() -> None:
    class NoStrSignal(SignalType2, LowerSignal):
        @classmethod
        def fromStr(cls, signal_str: str) -> t.Self:
            return cls()

    with pytest.raises(TypeError, match="__str__"):
        NoStrSignal.fromStr("a")

    class NoFromStrSignal(SignalType2, LowerSignal):
        def __str__(self) -> str:
            return "a"

    # Calling it doesn't make an instance, so Python doesn't check
    with pytest.raises(NotImplementedError):
        NoFromStrSignal.fromStr("a")
