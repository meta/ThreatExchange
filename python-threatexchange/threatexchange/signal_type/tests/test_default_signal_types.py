# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Checks across all the default signal types.

Tests for a single signal type belong in its SignalTypeAutoTest subclass.
"""

import functools
import importlib
import inspect
import pathlib
import typing as t

import pytest

import threatexchange
from threatexchange.cli.main import _DEFAULT_SIGNAL_TYPES
from threatexchange.extensions.manifest import ThreatExchangeExtensionManifest
from threatexchange.signal_type.signal_base import (
    DerivedFromContent,
    SignalType,
    SignalType2,
)
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
)

_PACKAGE_ROOT = pathlib.Path(threatexchange.__file__).parent


@functools.cache
def _auto_tested_signal_types() -> t.Set[t.Type[SignalType]]:
    """Every SignalType with a SignalTypeAutoTest in signal_type/"""
    ret = set()
    for path in (_PACKAGE_ROOT / "signal_type").rglob("test_*.py"):
        parts = path.relative_to(_PACKAGE_ROOT.parent).with_suffix("").parts
        module = importlib.import_module(".".join(parts))
        for obj in vars(module).values():
            if (
                isinstance(obj, type)
                and issubclass(obj, SignalTypeAutoTest)
                and hasattr(obj, "TYPE")
            ):
                ret.add(obj.TYPE)
    return ret


def test_signal_names_unique():
    """
    Verify uniqueness of signal type names across all signal types.
    """
    seen: t.Dict[str, t.Type[SignalType]] = {}
    for signal_type in _DEFAULT_SIGNAL_TYPES:
        name = signal_type.get_name()
        assert (
            name not in seen
        ), f"Two signal types share the same name: {signal_type!r} and {seen[name]}"
        seen[name] = signal_type


@pytest.mark.parametrize("signal_type", _DEFAULT_SIGNAL_TYPES)
def test_default_signal_types_have_auto_test(signal_type: t.Type[SignalType]):
    assert signal_type in _auto_tested_signal_types(), (
        f"Add a SignalTypeAutoTest subclass for {signal_type.__name__} "
        "(see signal_type/tests/signal_type_test_helper.py)"
    )


def _assert_complete_signal_type2(signal_type: t.Type[SignalType]) -> None:
    assert issubclass(signal_type, SignalType2)
    assert not inspect.isabstract(signal_type)
    if not issubclass(signal_type, DerivedFromContent):
        # The default raises NotImplementedError for these
        assert signal_type.compare_content is not SignalType.compare_content
    signal = signal_type.fromStr(signal_type.get_examples()[0])
    assert type(signal) is signal_type


@pytest.mark.parametrize("signal_type", _DEFAULT_SIGNAL_TYPES)
def test_default_signal_types_are_signal_type2(signal_type: t.Type[SignalType]):
    _assert_complete_signal_type2(signal_type)


@pytest.mark.parametrize("name", ["pdq_ocr", "tlsh", "vpdq.manifest"])
def test_extension_signal_types_are_signal_type2(name: str):
    try:
        manifest = ThreatExchangeExtensionManifest.load_from_module_name(
            f"threatexchange.extensions.{name}"
        )
    except ValueError as e:
        if not isinstance(e.__cause__, ImportError):
            raise
        pytest.skip(f"missing dependency: {e}")
    assert manifest.signal_types
    for signal_type in manifest.signal_types:
        _assert_complete_signal_type2(signal_type)
