# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the Photo PDQ plus OCR signal type.
Requires the installations of Optical character recognition (OCR) tools
"""

from dataclasses import dataclass
import typing as t
import pathlib

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.photo import PhotoContent

from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type import signal_base
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)

from threatexchange.signal_type.pdq.pdq_hasher import pdq_from_file
from threatexchange.extensions.pdq_ocr.ocr_utils import text_from_image_file


@dataclass(frozen=True, slots=True, eq=True)
class PdqOcrSignal(
    signal_base.SignalType2,
    signal_base.SimpleSignalType,
    signal_base.FileHasher,
    HasFbThreatExchangeIndicatorType,
):
    """
    PDQ is an open source photo similarity algorithm. See 'pdq.py'
    This signal type combines pdq hashes with a text string found using
    optical character recognition (OCR) on the image hashed. This adds an
    additional 'distance' using levenshtein string comparison.

    Accuracy of matches will depend on quality of OCR implementations and selected thresholds.
    (ocr_utils uses the open source pytesseract wrapper of tesseract)

    Serialized as "<pdq hex>,<ocr text>". The text may itself contain commas.
    """

    INDICATOR_TYPE: t.ClassVar[str] = "HASH_PDQ_OCR"

    # This may need to be updated (TODO make more configurable)
    # Hashes of distance less than or equal to this threshold are considered a 'match'
    PDQ_PLUS_OCR_CONFIDENT_MATCH_THRESHOLD: t.ClassVar[int] = 31
    # Match considered if 90% of the strings match
    LEVENSHTEIN_DISTANCE_PERCENT_THRESHOLD: t.ClassVar[int] = 90

    pdq_bytes: bytes
    text: str

    def __post_init__(self) -> None:
        PdqSignal(self.pdq_bytes)  # Raises ValueError unless 32 bytes
        if not self.text:
            raise ValueError("OCR text must not be empty")
        if self.text != self.text.strip():
            raise ValueError("OCR text must not have leading or trailing whitespace")

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Split on the first comma into the PDQ hash and the OCR text.

        The hash is parsed as PdqSignal.fromStr() does. The text is stripped
        and must not be empty; case and inner spacing are kept, as in
        RawTextSignal.
        """
        pdq_hex, sep, text = signal_str.partition(",")
        if not sep:
            raise ValueError("PDQ+OCR signal must be '<pdq hex>,<ocr text>'")
        return cls(PdqSignal.fromStr(pdq_hex).as_bytes, text.strip())

    def __str__(self) -> str:
        return f"{self.pdq_bytes.hex()},{self.text}"

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        return str(cls.fromStr(signal_str))

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [PhotoContent]

    @classmethod
    def get_index_cls(cls) -> t.Type["PdqOcrIndex"]:
        return PdqOcrIndex

    @classmethod
    def hash_from_file(cls, file: pathlib.Path) -> str:
        """The signal for an image, or "" if OCR found no text in it"""
        pdq_hash, quality = pdq_from_file(file)
        ocr_text = text_from_image_file(file).strip()
        if not ocr_text:
            return ""
        return str(cls(bytes.fromhex(pdq_hash), ocr_text))

    @classmethod
    def compare_hash(
        cls,
        hash1: str,
        hash2: str,
        pdq_dist_threshold: int = PDQ_PLUS_OCR_CONFIDENT_MATCH_THRESHOLD,
    ) -> signal_base.SignalComparisonResult:
        assert 0 <= pdq_dist_threshold <= 256
        signal_1 = cls.fromStr(hash1)
        signal_2 = cls.fromStr(hash2)

        pdq_result = PdqSignal.compare_hash(
            signal_1.pdq_bytes.hex(), signal_2.pdq_bytes.hex(), pdq_dist_threshold
        )
        if not pdq_result.match:
            return pdq_result
        text_result = RawTextSignal.matches_str(
            signal_1.text, signal_2.text, cls.LEVENSHTEIN_DISTANCE_PERCENT_THRESHOLD
        )
        return signal_base.SignalComparisonResult(
            text_result.match, pdq_result.distance
        )

    @staticmethod
    def get_examples() -> t.List[str]:
        return [
            "a72dd3eadec2800ba74b59a9532d0b22011fd9e0daa1da3f576e602db999a754,This is a sample text string",
            "b2539a60de78841da72fcdeb5da21bf00185632ddaadb23d174ea1885999cb65,This is a sample text string",
        ]


class PdqOcrIndex(signal_base.TrivialLinearSearchHashIndex):
    _SIGNAL_TYPE = PdqOcrSignal
