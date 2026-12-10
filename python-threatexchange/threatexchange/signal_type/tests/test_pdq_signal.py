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

    # Unslotted subclasses still get their own dict and weakrefs.
    class UnslottedVideoMD5Signal(VideoMD5Signal):
        pass

    other = UnslottedVideoMD5Signal("0" * 32)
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


def test_legacy_pdq_validation_still_accepts_trailing_newline() -> None:
    text = "a" * 64 + "\n"
    assert PdqSignal.validate_signal_str(text) == text
