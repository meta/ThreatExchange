# Copyright (c) Meta Platforms, Inc. and affiliates.

from typing import Self

import pytest

from threatexchange.signal_type.signal_base import SignalType

pytest.importorskip("pytesseract")

from threatexchange.extensions.pdq_ocr import pdq_ocr


class _StripTrailingPeriod(str):
    _checked = False

    def __bool__(self) -> bool:
        self._checked = True
        return True

    def strip(self, chars: str | None = None, /) -> str:
        stripped = super().strip(chars)
        return stripped.removesuffix(".") if self._checked else stripped


@pytest.mark.parametrize(
    "value",
    [
        f"  {'aB' * 32},Picnic, café\nBring a blanket.  \n",
        f"{'00' * 32},",
        "opaque legacy value",
        "\t\u2003\n",
    ],
)
def test_validation_preserves_legacy_output(value: str) -> None:
    expected = SignalType.validate_signal_str(value)
    signal = pdq_ocr.PdqOcrSignal.fromStr(value)
    assert isinstance(signal, pdq_ocr.PdqOcrSignal)
    assert pdq_ocr.PdqOcrSignal.validate_signal_str(value) == str(signal) == expected
    assert str(pdq_ocr.PdqOcrSignal.fromStr(str(signal))) == expected


def test_validation_and_factory_accept_the_empty_round_trip_value() -> None:
    signal = pdq_ocr.PdqOcrSignal.fromStr("")
    assert pdq_ocr.PdqOcrSignal.validate_signal_str("") == str(signal) == ""


def test_validate_signal_str_uses_subclass_factory() -> None:
    class CustomFactorySignal(pdq_ocr.PdqOcrSignal):
        @classmethod
        def fromStr(cls, signal_str: str) -> Self:
            return super().fromStr(f"{signal_str} (from factory)")

    assert CustomFactorySignal.validate_signal_str("picnic") == "picnic (from factory)"


def test_validation_keeps_subclass_output_without_stripping_again() -> None:
    text = "  legacy subclass value .  "
    expected = SignalType.validate_signal_str(_StripTrailingPeriod(text))
    assert expected == "legacy subclass value "
    signal = pdq_ocr.PdqOcrSignal.fromStr(_StripTrailingPeriod(text))
    assert str(signal) == expected
    assert pdq_ocr.PdqOcrSignal.validate_signal_str(_StripTrailingPeriod(text)) == str(
        signal
    )


def test_constructing_signal_does_not_generate_ocr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_file_read(*args: object) -> None:
        pytest.fail("Constructing a signal must not read an image")

    monkeypatch.setattr(pdq_ocr, "pdq_from_file", unexpected_file_read)
    monkeypatch.setattr(pdq_ocr, "text_from_image_file", unexpected_file_read)
    value = f"{'00' * 32},Picnic, bring a blanket"
    assert str(pdq_ocr.PdqOcrSignal(value)) == value
    assert str(pdq_ocr.PdqOcrSignal.fromStr(value)) == value


@pytest.mark.parametrize(
    "other_pdq, other_text, expected_match, expected_distance",
    [
        ("00" * 31 + "01", "PICNIC, BRING A BLANKET", True, 1),
        ("00" * 32, "x" * 21, False, 0),
        ("ff" * 32, "Picnic, bring a blanket", False, 256),
    ],
)
def test_pairwise_comparison_of_round_tripped_values(
    other_pdq: str,
    other_text: str,
    expected_match: bool,
    expected_distance: int,
) -> None:
    value = str(pdq_ocr.PdqOcrSignal(f"{'00' * 32},Picnic, bring a blanket"))
    other = str(pdq_ocr.PdqOcrSignal(f"{other_pdq},{other_text}"))
    result = pdq_ocr.PdqOcrSignal.compare_hash(value, other)
    assert result.match == expected_match
    assert result.distance.pretty_str() == str(expected_distance)


def test_extension_loads_without_adding_an_index() -> None:
    from threatexchange.extensions.pdq_ocr import TX_MANIFEST

    assert TX_MANIFEST.signal_types == (pdq_ocr.PdqOcrSignal,)
    with pytest.raises(NotImplementedError, match="does not provide an index"):
        pdq_ocr.PdqOcrSignal.get_index_cls()
