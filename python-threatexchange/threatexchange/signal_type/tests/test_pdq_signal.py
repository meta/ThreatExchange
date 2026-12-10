# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle
import typing as t
import weakref

import pytest

from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.pdq_index import PDQIndex
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.signal_base import BytesHasher, SignalType
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashValidateCase,
)


class TestPdqSignal(SignalTypeAutoTest):
    TYPE = PdqSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        canonical = "008102a5" * 8
        return [canonical, (canonical + "\n", canonical)]

    def get_compare_hash_cases(self) -> t.Iterable[THashValidateCase]:
        text = "008102a5" * 8
        return [(text, text)]


def test_pdq_value_round_trip() -> None:
    text = "008102a5" * 8
    value = PdqSignal.fromStr(text)

    assert type(value) is PdqSignal
    assert isinstance(value, SignalType)
    assert isinstance(value, BytesHasher)
    assert PdqSignal.get_name() == "pdq"
    assert PdqSignal.get_index_cls() is PDQIndex
    assert str(value) == text
    assert memoryview(value).readonly
    assert memoryview(value).tobytes() == bytes.fromhex(text)
    assert PdqSignal.fromStr(str(value)) == value
    assert hash(PdqSignal.fromStr(text)) == hash(value)
    restored = pickle.loads(pickle.dumps(value))
    assert type(restored) is PdqSignal
    assert restored == value


@pytest.mark.parametrize(
    "text",
    ["008102A5" * 8, " ".join(["00", "81", "02", "a5"] * 8)],
)
def test_pdq_factory_accepts_spellings_outside_legacy_validation(text: str) -> None:
    assert str(PdqSignal.fromStr(text)) == "008102a5" * 8
    with pytest.raises(ValueError, match="invalid PDQ hash"):
        PdqSignal.validate_signal_str(text)


@pytest.mark.parametrize(
    "text",
    ["", "a" * 63, "a" * 65, "g" * 64, "0 0" + "aa" * 31, "aa" * 31, "aa" * 33],
)
def test_pdq_text_apis_reject_invalid_hex_or_length(text: str) -> None:
    with pytest.raises(ValueError):
        PdqSignal.fromStr(text)
    with pytest.raises(ValueError):
        PdqSignal.validate_signal_str(text)


def test_pdq_value_construction_and_layout() -> None:
    with pytest.raises(ValueError):
        PdqSignal(b"\x00" * 31)
    with pytest.raises(ValueError):
        PdqSignal.fromhex("00")

    value = PdqSignal(b"\x00" * 32)
    assert not hasattr(value, "__dict__")
    with pytest.raises(AttributeError):
        setattr(value, "extra", 1)
    with pytest.raises(TypeError):
        weakref.ref(value)

    # Ordinary unslotted signal classes still get their own dict and weakrefs.
    other = VideoMD5Signal()
    setattr(other, "extra", 1)
    assert vars(other) == {"extra": 1}
    assert weakref.ref(other)() is other


def test_packed_constructor_accepts_bytes_subclass() -> None:
    class PackedBytes(bytes):
        pass

    packed = PackedBytes(b"\x00\x81\x02\xa5" * 8)
    value = PdqSignal(packed=packed)
    assert type(value) is PdqSignal
    assert str(value) == "008102a5" * 8
    with pytest.raises(ValueError):
        PdqSignal(PackedBytes(packed[:-1]))


def test_get_similar_signal_uses_canonical_text() -> None:
    canonical = "008102a5" * 8
    assert PdqSignal.get_similar_signal(canonical + "\n", distance=0) == canonical
