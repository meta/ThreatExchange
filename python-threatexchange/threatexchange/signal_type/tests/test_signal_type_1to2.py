# Copyright (c) Meta Platforms, Inc. and affiliates.

from dataclasses import dataclass
import pathlib
import typing as t
import warnings

import pytest

from threatexchange.cli.main import _DEFAULT_SIGNAL_TYPES
from threatexchange.cli.tests.fake_string_only_extension import (
    ContainsSignal,
    LowerSignal,
)
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.signals import SignalsContent, get_signal
from threatexchange.content_type.text import TextContent
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.signal_type.signal_base import (
    FileHasher,
    SignalType,
    SimpleSignalType,
    TrivialSignalTypeIndex,
)
from threatexchange.signal_type.signal_type_1to2 import (
    needs_string_backed_type,
    string_backed_type,
)
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
)

# Types without fromStr() are what this tests
pytestmark = pytest.mark.filterwarnings(
    "ignore:.*doesn't implement fromStr:DeprecationWarning"
)


class TestLowerSignal(SignalTypeAutoTest):
    TYPE = LowerSignal

    def get_validate_hash_cases(self):
        return ["a", (" a ", "a"), ("", ValueError)]

    def get_compare_hash_cases(self):
        return [("a", "a"), ("a", "b", False)]


class TestContainsSignal(SignalTypeAutoTest):
    TYPE = ContainsSignal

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
    "signal_type",
    [_FileSignal, _SlotsSignal, _InitSignal, _FrozenSignal, _FrozenSlotsSignal],
)
def test_class_shapes(signal_type: t.Type[SignalType], tmp_path: pathlib.Path) -> None:
    """Whatever the type defines for its own instances doesn't get in the way"""
    a = signal_type.fromStr(" a ")
    assert isinstance(a, signal_type)
    assert str(a) == "a"
    assert repr(a) == f"{signal_type.__name__}.fromStr('a')"
    assert a == signal_type.fromStr("a")
    assert a != signal_type.fromStr("b")
    assert len({a, signal_type.fromStr("a")}) == 1
    file = tmp_path / "a.txt"
    file.write_text("a")
    assert a.compare_content(FileContent.fromPath(file)).match


def test_signal_type_identity() -> None:
    a, b = LowerSignal.fromStr("a"), LowerSignal.fromStr("b")
    assert type(a) is type(b)
    assert a.get_name() == LowerSignal.get_name()
    # The known gap, and why lookups are by name
    assert type(a) is not LowerSignal
    assert get_signal(LowerSignal, SignalsContent([a])) == "a"


def test_from_content() -> None:
    signal = LowerSignal.fromContent(TextContent.fromStr("Some Text"))
    assert signal == LowerSignal.fromStr("some text")
    assert LowerSignal.fromContent(TextContent.fromStr(" ")) is None


def test_compare_content_it_cannot_read(tmp_path: pathlib.Path) -> None:
    file = tmp_path / "a.txt"
    file.write_text("needle")
    with pytest.raises(ValueError, match="Can't compare ContainsSignal to file"):
        ContainsSignal.fromStr("needle").compare_content(FileContent.fromPath(file))


def test_warns_once_per_type() -> None:
    class WarnSignal(LowerSignal):
        pass

    with pytest.warns(DeprecationWarning, match="WarnSignal doesn't implement"):
        WarnSignal.fromStr("a")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        WarnSignal.fromStr("b")


@pytest.mark.parametrize("signal_type", _DEFAULT_SIGNAL_TYPES)
def test_built_in_types_are_not_string_backed(signal_type: t.Type[SignalType]) -> None:
    assert not needs_string_backed_type(signal_type)
    signal = signal_type.fromStr(signal_type.get_examples()[0])
    assert type(signal) is signal_type


def test_needs_string_backed_type() -> None:
    assert needs_string_backed_type(LowerSignal)
    assert not needs_string_backed_type(string_backed_type(LowerSignal))
