# Copyright (c) Meta Platforms, Inc. and affiliates.

import inspect
import io
import pickle
import random
import subprocess
import sys
import warnings
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from threading import Barrier
from types import MethodType
from typing import TYPE_CHECKING, assert_type

import pytest
from packaging.version import Version

from threatexchange.signal_type import signal_base
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.signal_base import CanGenerateRandomSignal
from threatexchange.utils import legacy
from threatexchange.utils.legacy import (
    LegacyBehaviorRemovedError,
    pytx_legacy_behavior,
    setup_compatibility,
)


@pytest.fixture(autouse=True)
def clean_compatibility(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TX_COMPATIBILITY", raising=False)
    monkeypatch.setattr(legacy, "_configured_mode", None)
    monkeypatch.setattr(legacy, "_noticed", set())


def _replacement(value: object = 1, /, *, label: str = "item") -> str:
    if value == -1:
        raise TypeError("from the replacement")
    return f"new {label}:{value}"


# The real callable allows the default. Misleading replacement metadata is not
# part of the contract and must not influence dispatch or the public signature.
setattr(_replacement, "__signature__", inspect.Signature())


@pytx_legacy_behavior(deprecated_since="1.10", alternative=_replacement)
def _old(value: int = 1, /, *, label: str = "item") -> str:
    """Return the legacy label."""
    return f"old {label}:{value}"


@pytest.mark.parametrize(
    "mode,expected,notice",
    [
        (None, "old", True),
        ("1.9", "old", False),
        ("1.10", "old", True),
        ("1.99", "old", True),
        ("2.0rc1", "new", True),
        (" 3.0 ", "new", True),
        (" legacy ", "old", True),
        ("new", "new", True),
    ],
)
def test_real_calls_in_each_mode(
    mode: str | None,
    expected: str,
    notice: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if mode is not None:
        monkeypatch.setenv("TX_COMPATIBILITY", mode)
    assert assert_type(_old(), str) == f"{expected} item:1"
    assert _old(4, label="example") == f"{expected} example:4"
    assert _old(label="other") == f"{expected} other:1"
    assert _old.__name__ == "_old"
    assert _old.__doc__ == "Return the legacy label."
    signature = inspect.signature(_old)
    assert str(signature) == "(value: int = 1, /, *, label: str = 'item') -> str"
    captured = capsys.readouterr()
    assert not captured.out
    if notice:
        (line,) = captured.err.splitlines()
        assert "_old: Deprecated since 1.10; removal in major 2." in line
        assert "Use _replacement instead." in line
    else:
        assert not captured.err
    if TYPE_CHECKING:
        _old(value=4)  # type: ignore[call-arg]
        _old("not an int")  # type: ignore[arg-type]


def test_new_mode_propagates_replacement_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _replacement(5) == "new item:5"
    assert not capsys.readouterr().err
    monkeypatch.setenv("TX_COMPATIBILITY", "new")
    with pytest.raises(TypeError, match="from the replacement"):
        _old(-1)
    assert "Use _replacement instead." in capsys.readouterr().err


@pytest.mark.parametrize("bind", [False, True])
def test_callable_without_a_name_can_replace_legacy(
    bind: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def modern(_receiver: object, value: int = 1, /, *, label: str = "") -> str:
        return f"new {label}:{value}"

    adapter = partial(modern, label="adapter")
    replacement = MethodType(adapter, object()) if bind else partial(adapter, object())

    @pytx_legacy_behavior(deprecated_since="1.0", alternative=replacement)
    def old(value: int = 1, /) -> str:
        return f"old item:{value}"

    monkeypatch.setenv("TX_COMPATIBILITY", "new")
    assert old() == "new adapter:1"
    assert "Use the replacement directly." in capsys.readouterr().err


def test_setup_and_override(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _old() == "old item:1"  # A call does not consume the setup slot.
    with pytest.raises(ValueError):
        setup_compatibility("not a version")
    monkeypatch.setenv("TX_COMPATIBILITY", "legacy")
    setup_compatibility(Version("2.0"))
    assert _old() == "old item:1"
    with pytest.raises(RuntimeError, match="already been configured"):
        setup_compatibility("not a version")
    for invalid in ("", "NEW", "1!2.0"):
        monkeypatch.setenv("TX_COMPATIBILITY", invalid)
        with pytest.raises(ValueError, match="TX_COMPATIBILITY"):
            _old()
    monkeypatch.setenv("TX_COMPATIBILITY", "1.9")
    assert _old() == "old item:1"
    monkeypatch.delenv("TX_COMPATIBILITY")
    assert _old() == "new item:1"


def test_simultaneous_setup_has_one_winner() -> None:
    start = Barrier(2, timeout=5)

    def configure(mode: str) -> str | None:
        start.wait()
        try:
            setup_compatibility(mode)
        except RuntimeError:
            return None
        return mode

    with ThreadPoolExecutor(2) as pool:
        winners = [mode for mode in pool.map(configure, ["legacy", "new"]) if mode]
    (winner,) = winners
    assert _old() == f"{'old' if winner == 'legacy' else 'new'} item:1"


@pytest.mark.parametrize("reject_mode", ["2.0rc1", "new"])
def test_removal_without_replacement(
    reject_mode: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    @pytx_legacy_behavior(deprecated_since="0.4", remove_in_major=2)
    def old() -> str:
        return "legacy"

    monkeypatch.setenv("TX_COMPATIBILITY", reject_mode)
    with pytest.raises(LegacyBehaviorRemovedError, match="Migrate off this API"):
        old()
    assert not capsys.readouterr().err

    monkeypatch.setenv("TX_COMPATIBILITY", "1.0")
    assert old() == "legacy"
    assert "removal in major 2" in capsys.readouterr().err


def test_once_per_feature_across_threads_and_warning_filters(
    capsys: pytest.CaptureFixture[str],
) -> None:
    @pytx_legacy_behavior(deprecated_since="1.0")
    def other() -> int:
        return 7

    start = Barrier(4, timeout=5)

    def call_old(value: int) -> str:
        start.wait()
        return _old(value)

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with ThreadPoolExecutor(4) as pool:
            assert list(pool.map(call_old, range(4))) == [
                f"old item:{value}" for value in range(4)
            ]
        assert other() == 7
    captured = capsys.readouterr()
    assert not captured.out
    first, second = captured.err.splitlines()
    assert "_old:" in first
    assert ".other:" in second


@pytest.mark.parametrize("mode,expected", [("legacy", "old"), ("new", "new")])
def test_unwritable_stderr_does_not_block_dispatch(
    mode: str,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("TX_COMPATIBILITY", mode)
    with monkeypatch.context() as patch:
        closed_stream = io.StringIO()
        closed_stream.close()
        patch.setattr(sys, "stderr", closed_stream)
        assert _old() == f"{expected} item:1"
    assert _old() == f"{expected} item:1"
    assert "_old: Deprecated" in capsys.readouterr().err


def test_legacy_function_without_module(capsys: pytest.CaptureFixture[str]) -> None:
    def old_body() -> int:
        return 7

    # Dynamically defined functions need not have a module name.
    setattr(old_body, "__module__", None)
    old = pytx_legacy_behavior(deprecated_since="1.0")(old_body)
    assert old() == 7
    assert ".old_body: Deprecated since 1.0" in capsys.readouterr().err


def test_fresh_interpreters_each_print_one_notice() -> None:
    legacy_source = Path(legacy.__file__).resolve()
    program = """
from pathlib import Path
import sys
source = Path(sys.argv[1])
sys.path.insert(0, str(source.parents[2]))
from threatexchange.utils import legacy
assert Path(legacy.__file__).resolve() == source
@legacy.pytx_legacy_behavior(deprecated_since='1.0')
def old():
    return 'legacy'
assert old() == old() == 'legacy'
"""
    for _ in range(2):
        result = subprocess.run(
            [sys.executable, "-P", "-B", "-Wignore", "-c", program, str(legacy_source)],
            capture_output=True,
            check=True,
            text=True,
            timeout=10,
        )
        assert not result.stdout
        (line,) = result.stderr.splitlines()
        assert line.startswith("__main__.old: Deprecated since 1.0")


def test_method_binding_in_both_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    def modern_class(cls: type, value: int) -> str:
        return f"{cls.__name__}:{value}"

    def modern_static(value: int) -> str:
        return f"new:{value}"

    class Example:
        @classmethod
        @pytx_legacy_behavior(deprecated_since="1.0", alternative=modern_class)
        def old_class(cls, value: int) -> str:
            return f"{cls.__name__}={value}"

        @staticmethod
        @pytx_legacy_behavior(deprecated_since="1.0", alternative=modern_static)
        def old_static(value: int) -> str:
            return f"old:{value}"

    assert Example.old_class(1) == "Example=1"
    assert Example().old_static(1) == "old:1"
    monkeypatch.setenv("TX_COMPATIBILITY", "new")
    assert Example().old_class(2) == "Example:2"
    assert Example.old_static(2) == "new:2"


def test_invalid_policy_and_unsupported_original() -> None:
    with pytest.raises(ValueError):
        pytx_legacy_behavior(deprecated_since="invalid")
    with pytest.raises(ValueError, match="remove_in_major"):
        pytx_legacy_behavior(deprecated_since="2.1", remove_in_major=2)

    async def coroutine() -> None:
        pass

    with pytest.raises(TypeError, match="synchronous function"):
        pytx_legacy_behavior(deprecated_since="1.0")(coroutine)
    with pytest.raises(TypeError, match="synchronous function"):
        pytx_legacy_behavior(deprecated_since="1.0")(object)


def test_mixin_remains_nominal_and_ungated(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class ExtensionSignal(VideoMD5Signal, CanGenerateRandomSignal):
        pass

    for mode in ("legacy", "new", "invalid"):
        monkeypatch.setenv("TX_COMPATIBILITY", mode)
        assert signal_base.CanGenerateRandomSignal is CanGenerateRandomSignal
        assert (
            pickle.loads(pickle.dumps(CanGenerateRandomSignal))
            is CanGenerateRandomSignal
        )
        assert inspect.isabstract(CanGenerateRandomSignal)
        assert not issubclass(VideoMD5Signal, CanGenerateRandomSignal)
        assert issubclass(ExtensionSignal, CanGenerateRandomSignal)
        assert ExtensionSignal.get_random_signal(random.Random(1)) == (
            VideoMD5Signal.get_random_signal(random.Random(1))
        )
    assert not capsys.readouterr().err
