# Copyright (c) Meta Platforms, Inc. and affiliates.

import collections.abc
import json
import pathlib
import dacite
import dataclasses
from enum import Enum
import types
import typing as t

T = t.TypeVar("T")


def dataclass_dump_file(path: pathlib.Path, obj) -> None:
    with path.open("w") as fp:
        dataclass_dump(fp, obj)


def dataclass_dump_dict(obj: t.Any) -> t.Dict[str, t.Any]:
    json_dict = dataclasses.asdict(obj)
    # Sanity check - we want to make sure it will also come out the other end
    # And this will wrong-type error if it can't
    obj_sanity_check = dataclass_load_dict(json_dict, obj.__class__)
    assert obj == obj_sanity_check, "object changed during serialization?"
    return json_dict


def dataclass_dump(fp: t.IO[str], obj) -> None:
    json_dict = dataclass_dump_dict(obj)
    return json.dump(json_dict, fp, indent=2, default=_json_cast_default)


def dataclass_dumps(obj) -> str:
    json_dict = dataclass_dump_dict(obj)
    return json.dumps(json_dict, indent=2, default=_json_cast_default)


def dataclass_load_file(
    path: pathlib.Path, cls: t.Type[T], *, default: t.Optional[T] = None
) -> T:
    if not path.is_file():
        if default is not None:
            return default
        raise ValueError(f"cannot load dataclass: no such file {path}")
    with path.open("r") as fp:
        return dataclass_load(fp, cls)


def dataclass_load(fp: t.IO[str], cls: t.Type[T]) -> T:
    json_dict = json.load(fp)
    return dataclass_load_dict(json_dict, cls)


def dataclass_loads(s: str, cls: t.Type[T]) -> T:
    json_dict = json.loads(s)
    return dataclass_load_dict(json_dict, cls)


def dataclass_load_dict(json_dict: t.Dict[str, t.Any], cls: t.Type[T]) -> T:
    return dacite.from_dict(
        data_class=cls,
        data=_coerce_json_keys(cls, json_dict),
        config=dacite.Config(cast=[Enum, set, tuple]),
    )


# JSON object keys are always strings, so json.dumps() turns a key like 42
# into "42". dacite rebuilds mapping values from the type hints, but passes
# keys through as they are, and its cast and type_hooks never apply to keys
# (upstream: konradhalas/dacite#239). A field like
# NCMECSignalMetadata.member_entries: Dict[int, Set[str]] would then fail
# to load with WrongTypeError. So before dacite runs, we walk the type hints
# ourselves and convert string keys back to the declared key type.
#
# cattrs (cattrs.preconf.json) converts keys correctly and works with plain
# @dataclass, so it is a potential replacement for this module. We haven't
# switched because too much existing code relies on dacite: this module's
# Config(cast=...) behavior, dacite exceptions caught by callers in the CLI
# and HMA, and direct dacite use in the StopNCII client. Note that cattrs
# leaves out init=False fields (like CollaborationConfig.api) unless it is
# set up with _cattrs_include_init_false=True.


def _coerce_json_keys(tp: t.Any, data: t.Any) -> t.Any:
    """
    Return a copy of JSON-decoded `data` with mapping keys converted to the
    key types declared in `tp`. Anything it doesn't understand is returned
    unchanged, leaving dacite to accept it or raise.
    """
    if data is None:
        return None
    if dataclasses.is_dataclass(tp) and isinstance(tp, type):
        if not isinstance(data, dict):
            return data
        hints = t.get_type_hints(tp)
        return {
            k: _coerce_json_keys(hints[k], v) if k in hints else v
            for k, v in data.items()
        }
    origin = t.get_origin(tp)
    args = t.get_args(tp)
    if origin is t.Union or origin is types.UnionType:
        non_none = [a for a in args if a is not type(None)]
        # With several non-None options we can't tell which one applies
        return _coerce_json_keys(non_none[0], data) if len(non_none) == 1 else data
    if not isinstance(origin, type):
        return data
    if issubclass(origin, collections.abc.Mapping) and isinstance(data, dict):
        key_type, value_type = args or (t.Any, t.Any)
        return {
            _coerce_json_key(key_type, k): _coerce_json_keys(value_type, v)
            for k, v in data.items()
        }
    if issubclass(origin, tuple) and isinstance(data, list):
        if args and args[-1] is not Ellipsis:  # Tuple[int, str]
            return [_coerce_json_keys(a, v) for a, v in zip(args, data)]
        return [_coerce_json_keys(args[0] if args else t.Any, v) for v in data]
    if issubclass(
        origin, (collections.abc.Sequence, collections.abc.Set)
    ) and isinstance(data, list):
        item_type = args[0] if args else t.Any
        return [_coerce_json_keys(item_type, v) for v in data]
    return data


def _coerce_json_key(key_type: t.Any, key: t.Any) -> t.Any:
    """Convert a single JSON string key to `key_type`, if we know how"""
    if not isinstance(key, str) or not isinstance(key_type, type):
        return key
    try:
        if issubclass(key_type, Enum):
            # Enum keys are written as their value, which may not be a str
            for member in key_type:
                if str(member.value) == key:
                    return member
            return key
        if issubclass(key_type, bool):  # before int: bool is a subclass of int
            return {"true": True, "false": False}.get(key, key)
        if issubclass(key_type, (int, float)):
            return key_type(key)
    except ValueError:
        pass
    return key


def _json_cast_default(obj):
    if isinstance(obj, set):
        return list(obj)
    if isinstance(obj, Enum):
        return obj.value
    raise TypeError
