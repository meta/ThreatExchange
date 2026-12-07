# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Explicit compatibility policy for legacy pytx functions."""

import inspect
import os
import sys
from functools import wraps
from threading import Lock
from typing import Callable, Literal, ParamSpec, TypeVar, cast

from packaging.version import Version

_P = ParamSpec("_P")
_R = TypeVar("_R")
_Mode = Literal["legacy", "new"] | Version
_ENV = "TX_COMPATIBILITY"
_lock = Lock()
_configured_mode: _Mode | None = None
_noticed: set[tuple[str, str]] = set()


class LegacyBehaviorRemovedError(RuntimeError):
    """The selected compatibility mode does not permit a legacy call."""


def _version(value: str | Version) -> Version:
    version = value if isinstance(value, Version) else Version(value)
    if version.epoch:
        raise ValueError("Compatibility versions must have epoch zero")
    return version


def _parse_mode(value: str | Version) -> _Mode:
    if isinstance(value, str):
        value = value.strip()
        if value == "legacy":
            return "legacy"
        if value == "new":
            return "new"
    return _version(value)


def setup_compatibility(mode: str | Version) -> None:
    """
    Set the process default once, before calling legacy APIs.

    Accepts 'legacy', 'new', or an epoch-zero PEP 440 version. Invalid input
    leaves setup available; any attempt after successful setup raises
    RuntimeError, even if TX_COMPATIBILITY overrides the default.
    """
    global _configured_mode
    error = "pytx compatibility has already been configured"
    with _lock:
        if _configured_mode is not None:
            raise RuntimeError(error)
    resolved = _parse_mode(mode)
    with _lock:
        if _configured_mode is not None:
            raise RuntimeError(error)
        _configured_mode = resolved


def _mode() -> _Mode:
    override = os.environ.get(_ENV)
    if override is not None:
        try:
            return _parse_mode(override)
        except ValueError:
            raise ValueError(
                f"{_ENV} must be 'legacy', 'new', or an epoch-zero PEP 440 version"
            ) from None
    with _lock:
        return _configured_mode if _configured_mode is not None else "legacy"


def _notice_once(feature: tuple[str, str], message: str) -> None:
    stream = sys.stderr
    if stream is None:
        return
    with _lock:
        if feature in _noticed:
            return
        _noticed.add(feature)
    # Reserve the notice before writing, without holding a lock across user I/O.
    line = f"{message}\n"
    emitted = False
    try:
        emitted = stream.write(line) == len(line)
    except (OSError, ValueError):
        # An unavailable or closed stderr must not block a permitted call.
        pass
    finally:
        if not emitted:
            with _lock:
                _noticed.remove(feature)


def _is_sync_function(function: object) -> bool:
    return (
        inspect.isfunction(function)
        and not inspect.iscoroutinefunction(function)
        and not inspect.isgeneratorfunction(function)
        and not inspect.isasyncgenfunction(function)
    )


def pytx_legacy_behavior(
    *,
    deprecated_since: str,
    alternative: Callable[..., object] | None = None,
    remove_in_major: int | None = None,
) -> Callable[[Callable[_P, _R]], Callable[_P, _R]]:
    """
    Retain a synchronous function's signature when selecting its behavior.

    A replacement must accept every call the legacy function accepts and return
    a compatible result. This is the replacement author's contract, not a
    runtime signature check. Use a typed adapter if the implementations differ.

    The library defaults to legacy. TX_COMPATIBILITY takes precedence over
    setup_compatibility(). A pinned version before deprecated_since uses the
    legacy body quietly; at the removal major or later (including prereleases),
    it uses the replacement or raises LegacyBehaviorRemovedError. Removal
    defaults to the next major. 'legacy' and 'new' force either path.

    At or after the cutoff, or in either forced mode, a permitted call through
    the old API writes one stderr notice per feature per interpreter. A call
    rejected by the compatibility policy does not emit a separate notice.
    For methods, put this decorator closest to def, inside classmethod or
    staticmethod. Classes, coroutine functions and generator functions are not
    supported.
    """
    cutoff = _version(deprecated_since)
    removal = cutoff.major + 1 if remove_in_major is None else remove_in_major
    if removal <= cutoff.major:
        raise ValueError("remove_in_major must be later than deprecated_since's major")

    def decorate(function: Callable[_P, _R]) -> Callable[_P, _R]:
        if not _is_sync_function(function):
            raise TypeError("pytx_legacy_behavior requires a synchronous function")

        module = function.__module__ or ""
        feature = (module, function.__qualname__)
        name = f"{module}.{function.__qualname__}" if module else function.__qualname__
        # The caller supplies this contract. Infer _P and _R from the legacy
        # function, not the alternative, which may accept more or return less.
        replacement = cast(Callable[_P, _R] | None, alternative)
        if alternative is None:
            migration = "Migrate off this API."
        elif inspect.isfunction(alternative):
            migration = f"Use {alternative.__qualname__} instead."
        else:
            migration = "Use the replacement directly."
        policy = f"Deprecated since {cutoff}; removal in major {removal}. {migration}"

        @wraps(function)
        def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> _R:
            mode = _mode()
            if mode == "new" or isinstance(mode, Version) and mode.major >= removal:
                if replacement is None:
                    raise LegacyBehaviorRemovedError(
                        f"{name} is unavailable in compatibility mode {mode}. {policy}"
                    )
                _notice_once(feature, f"{name}: {policy}")
                return replacement(*args, **kwargs)
            if mode == "legacy" or isinstance(mode, Version) and mode >= cutoff:
                _notice_once(feature, f"{name}: {policy}")
            return function(*args, **kwargs)

        return wrapped

    return decorate
