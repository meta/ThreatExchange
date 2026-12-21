# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import typing as t

import pytest

from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashCompareCase,
    THashValidateCase,
)

pytest.importorskip("pytesseract")

from threatexchange.extensions.pdq_ocr import pdq_ocr  # noqa: E402
from threatexchange.extensions.pdq_ocr.pdq_ocr import PdqOcrSignal  # noqa: E402

TEST_FILE = pathlib.Path(__file__).parents[4] / "data" / "sample-b.jpg"
# PDQ of TEST_FILE
TEST_FILE_PDQ = PdqSignal.get_examples()[0]

PDQ_A = "a72dd3eadec2800ba74b59a9532d0b22011fd9e0daa1da3f576e602db999a754"
PDQ_B = "b2539a60de78841da72fcdeb5da21bf00185632ddaadb23d174ea1885999cb65"


class TestPdqOcrSignal(SignalTypeAutoTest):
    TYPE = PdqOcrSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        return [
            f"{PDQ_A},Sample text",
            f"{PDQ_A},Text, with a comma",  # Splits on the first comma only
            f"{PDQ_A},Two\nlines",  # Inner whitespace is kept
            (f" {PDQ_A.upper()} ,  Sample text \n", f"{PDQ_A},Sample text"),
            ("", ValueError),
            (PDQ_A, ValueError),  # No text
            (f"{PDQ_A},", ValueError),
            (f"{PDQ_A},  \n", ValueError),
            (",Sample text", ValueError),  # No hash
            ("aa" * 31 + ",Sample text", ValueError),
            ("aa" * 33 + ",Sample text", ValueError),
            ("g" * 64 + ",Sample text", ValueError),
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        a = f"{PDQ_A},This is a sample text string"
        return [
            (a, a, True, 0),
            (a, f"{PDQ_A},This is a simple text string", True, 0),
            (a, f"{PDQ_B},This is a sample text string", False, 84),
        ]


@pytest.mark.parametrize(
    ("ocr_text", "expected"),
    [
        ("Hello, world\n\x0c", f"{TEST_FILE_PDQ},Hello, world"),
        ("  \n\x0c", ""),  # OCR found no text, so there's no signal
        ("", ""),  # tesseract isn't installed
    ],
)
def test_hash_from_file(
    monkeypatch: pytest.MonkeyPatch, ocr_text: str, expected: str
) -> None:
    # Fake the OCR, so the test doesn't need the tesseract binary
    monkeypatch.setattr(pdq_ocr, "text_from_image_file", lambda _path: ocr_text)
    assert PdqOcrSignal.hash_from_file(TEST_FILE) == expected


def test_instance_fields() -> None:
    signal = PdqOcrSignal.fromStr(f"{PDQ_A},Sample text")
    assert signal == PdqOcrSignal(bytes.fromhex(PDQ_A), "Sample text")
    with pytest.raises(ValueError):
        PdqOcrSignal(b"\0" * 31, "Sample text")
    with pytest.raises(ValueError):
        PdqOcrSignal(bytes.fromhex(PDQ_A), " Sample text")
