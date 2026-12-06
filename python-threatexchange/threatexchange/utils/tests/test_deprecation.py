# Copyright (c) Meta Platforms, Inc. and affiliates.

import inspect
import warnings

import pytest

from threatexchange.utils.deprecation import deprecated


def test_deprecated_function_preserves_behavior_and_metadata() -> None:
    def old_add(value: int, *, increment: int = 1) -> int:
        """Add an increment."""
        return value + increment

    message = "old_add() is deprecated; use add() instead."
    marked = deprecated(message)(old_add)

    assert marked.__name__ == old_add.__name__
    assert marked.__qualname__ == old_add.__qualname__
    assert marked.__doc__ == old_add.__doc__
    assert inspect.signature(marked) == inspect.signature(old_add)
    assert getattr(marked, "__deprecated__") == message

    with pytest.warns(DeprecationWarning) as recorded:
        assert marked(3, increment=4) == 7
    assert len(recorded) == 1
    assert str(recorded[0].message) == message
    assert recorded[0].filename == __file__

    with warnings.catch_warnings(record=True) as ignored:
        warnings.simplefilter("ignore", DeprecationWarning)
        assert marked(3) == 4
    assert not ignored

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        with pytest.raises(DeprecationWarning, match="use add"):
            marked(3)


def test_deprecated_methods_preserve_binding() -> None:
    class Counter:
        def __init__(self, value: int) -> None:
            self.value = value

        @deprecated("Use Counter.value instead.")
        def old_value(self) -> int:
            return self.value

        @classmethod
        @deprecated("Construct Counter directly instead.")
        def old_create(cls, value: int) -> "Counter":
            return cls(value)

        @staticmethod
        @deprecated("Use abs() instead.")
        def old_magnitude(value: int) -> int:
            return abs(value)

    with pytest.warns(DeprecationWarning, match="Construct Counter directly"):
        counter = Counter.old_create(-4)
    with pytest.warns(DeprecationWarning, match="Use Counter.value"):
        assert counter.old_value() == -4
    with pytest.warns(DeprecationWarning, match="Use abs"):
        assert counter.old_magnitude(-4) == 4


def test_deprecated_class_remains_the_same_class() -> None:
    class OldCounter:
        """A counter with an initial value."""

        def __init__(self, value: int) -> None:
            self.value = value

    message = "OldCounter is deprecated; use Counter instead."
    marked = deprecated(message)(OldCounter)
    assert marked is OldCounter
    assert marked.__name__ == "OldCounter"
    assert marked.__doc__ == "A counter with an initial value."
    assert getattr(marked, "__deprecated__") == message

    with pytest.warns(DeprecationWarning, match="use Counter"):
        counter = marked(5)
    assert type(counter) is OldCounter
    assert counter.value == 5

    class Mixin:
        enabled = False

        def __init_subclass__(cls) -> None:
            super().__init_subclass__()
            cls.enabled = True

    with pytest.warns(DeprecationWarning, match="use Counter"):

        class Derived(OldCounter, Mixin):
            pass

    assert Derived.enabled
    assert Derived(7).value == 7


def test_static_only_class_marker_preserves_signature_and_static_hook() -> None:
    class OldCounter:
        subclasses = 0

        def __init__(self, value: int) -> None:
            self.value = value

        @staticmethod
        def __init_subclass__() -> None:
            OldCounter.subclasses += 1

    signature = inspect.signature(OldCounter)
    marked = deprecated("Use Counter instead.", category=None)(OldCounter)
    assert marked is OldCounter
    assert inspect.signature(marked) == signature

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)

        class Derived(OldCounter):
            pass

        assert Derived(5).value == 5
    assert OldCounter.subclasses == 1


def test_static_only_coroutine_marker_preserves_introspection() -> None:
    async def old_async() -> None:
        return None

    marked = deprecated("Use new_async() instead.", category=None)(old_async)
    assert marked is old_async
    assert inspect.iscoroutinefunction(marked)
