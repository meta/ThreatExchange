# Copyright (c) Meta Platforms, Inc. and affiliates.

import dataclasses
import enum
import json
import typing as t

import dacite
import pytest

from threatexchange.exchanges.fetch_state import SignalOpinionCategory
from threatexchange.exchanges.impl.ncmec_api import NCMECSignalMetadata
from threatexchange.utils import dataclass_json


class Color(enum.Enum):
    RED = "red"
    BLUE = "blue"


@dataclasses.dataclass
class Inner:
    by_id: t.Dict[int, str]


@dataclasses.dataclass
class Keyed:
    int_keys: t.Dict[int, t.Set[str]] = dataclasses.field(default_factory=dict)
    float_keys: t.Dict[float, int] = dataclasses.field(default_factory=dict)
    bool_keys: t.Dict[bool, int] = dataclasses.field(default_factory=dict)
    str_enum_keys: t.Dict[Color, int] = dataclasses.field(default_factory=dict)
    int_enum_keys: t.Dict[SignalOpinionCategory, int] = dataclasses.field(
        default_factory=dict
    )
    optional_keys: t.Optional[t.Dict[int, str]] = None
    pipe_optional_keys: t.Dict[int, str] | None = None
    nested: t.Dict[int, t.Dict[int, str]] = dataclasses.field(default_factory=dict)
    in_list: t.List[t.Dict[int, str]] = dataclasses.field(default_factory=list)
    in_tuple: t.Tuple[t.Dict[int, str], ...] = ()
    inner: t.Optional[Inner] = None
    str_keys: t.Dict[str, int] = dataclasses.field(default_factory=dict)


def _enum_keys_to_values(d: t.Any) -> t.Any:
    # json.dumps refuses Enum keys, so write them as the stored JSON would
    if isinstance(d, dict):
        return {
            (k.value if isinstance(k, enum.Enum) else k): _enum_keys_to_values(v)
            for k, v in d.items()
        }
    if isinstance(d, (list, tuple)):
        return [_enum_keys_to_values(v) for v in d]
    return d


def test_ncmec_metadata_round_trip() -> None:
    md = NCMECSignalMetadata(member_entries={42: {"A1", "B2"}, 7: set()})
    as_json = dataclass_json.dataclass_dumps(md)
    assert '"42"' in as_json
    assert dataclass_json.dataclass_loads(as_json, NCMECSignalMetadata) == md


def test_non_str_keys_round_trip() -> None:
    obj = Keyed(
        int_keys={1: {"a"}, -5: set()},
        float_keys={1.5: 1},
        bool_keys={True: 1, False: 0},
        str_enum_keys={Color.RED: 1},
        int_enum_keys={SignalOpinionCategory.POSITIVE_CLASS: 2},
        optional_keys={3: "x"},
        pipe_optional_keys={4: "y"},
        nested={1: {2: "z"}},
        in_list=[{5: "l"}],
        in_tuple=({6: "t"},),
        inner=Inner({7: "i"}),
        str_keys={"8": 8},
    )
    raw = json.loads(
        json.dumps(
            _enum_keys_to_values(dataclasses.asdict(obj)),
            default=dataclass_json._json_cast_default,
        )
    )
    assert dataclass_json.dataclass_load_dict(raw, Keyed) == obj


def test_unconvertible_key_still_fails() -> None:
    with pytest.raises(dacite.WrongTypeError):
        dataclass_json.dataclass_load_dict({"int_keys": {"abc": []}}, Keyed)
