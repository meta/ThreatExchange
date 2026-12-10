# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle
import typing as t
import weakref

import pytest

from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.pdq_index import PDQIndex
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.signal_base import BytesHasher, SignalType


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
    ["008102A5" * 8, " \t" + "00 81\t02 A5\n" * 8 + "\r"],
)
def test_fromstr_normalizes_hex_spelling(text: str) -> None:
    canonical = "008102a5" * 8
    value = PdqSignal.fromStr(text)
    assert value == PdqSignal.fromStr(canonical)
    assert str(value) == canonical


@pytest.mark.parametrize(
    "text",
    ["", "a" * 63, "a" * 65, "g" * 64, "0 0" + "aa" * 31, "aa" * 31, "aa" * 33],
)
def test_fromstr_rejects_invalid_hex_or_length(text: str) -> None:
    with pytest.raises(ValueError):
        PdqSignal.fromStr(text)


def test_pdq_value_construction_and_layout() -> None:
    with pytest.raises(TypeError):
        PdqSignal.fromStr(t.cast(str, 32))
    with pytest.raises(TypeError):
        PdqSignal(t.cast(bytes, 32))
    with pytest.raises(TypeError):
        PdqSignal()  # type: ignore[call-arg]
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
    value = PdqSignal(packed)
    assert type(value) is PdqSignal
    assert str(value) == "008102a5" * 8
    with pytest.raises(ValueError):
        PdqSignal(PackedBytes(packed[:-1]))


def test_packed_constructor_uses_actual_type() -> None:
    class PackedBytes(bytes):
        def __getattribute__(self, name: str) -> t.Any:
            if name == "__class__":
                return str
            return super().__getattribute__(name)

    packed = PackedBytes(b"\x00\x81\x02\xa5" * 8)
    assert str(PdqSignal(packed=packed)) == "008102a5" * 8
    with pytest.raises(TypeError):
        PdqSignal.validate_signal_str(t.cast(str, packed))


@pytest.mark.parametrize("suffix", ["", "\n"])
def test_pdq_accepts_legacy_text_and_serializes_canonical_hex(suffix: str) -> None:
    canonical = "008102a5" * 8
    text = canonical + suffix
    value = PdqSignal(text)

    assert type(value) is PdqSignal
    assert value == PdqSignal(packed=bytes.fromhex(canonical))
    assert str(value) == canonical
    assert PdqSignal.validate_signal_str(text) == canonical
    assert PdqSignal.get_similar_signal(text, distance=0) == canonical


@pytest.mark.parametrize(
    "text",
    ["a" * 63, "a" * 65, "g" * 64, "A" * 64, "aa " * 32, "aa" * 32 + "\r\n"],
)
def test_pdq_rejects_text_outside_legacy_validator_syntax(text: str) -> None:
    with pytest.raises(ValueError):
        PdqSignal(text)
    with pytest.raises(ValueError):
        PdqSignal.validate_signal_str(text)


def test_pdq_text_validation_rejects_packed_bytes() -> None:
    with pytest.raises(TypeError):
        PdqSignal.validate_signal_str(t.cast(str, b"\x00" * 32))
