#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL signal type.
"""

import random
import typing as t

from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.url import URLContent
from threatexchange.signal_type import signal_base
from threatexchange.exchanges.impl.fb_threatexchange_signal import (
    HasFbThreatExchangeIndicatorType,
)


def _as_plain_str(value: str) -> str:
    # Preserve a plain str as-is, and use a subclass's text rather than its
    # conversion or indexing overrides.
    if type(value) is str:
        return value
    if not isinstance(value, str):
        raise TypeError("URL signal must be a string")
    return str.__str__(value)


class URLSignal(
    signal_base.SimpleSignalType,
    signal_base.MatchesStr,
    HasFbThreatExchangeIndicatorType,
):
    """
    Wrapper around URL links, such as https://github.com/
    """

    INDICATOR_TYPE = {"URI", "RAW_URI"}

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        """
        Store an already-trimmed URL signal string without changing it.

        Use fromStr() for raw input. An empty internal value is valid because
        legacy validation trims nonempty whitespace-only input to an empty string.
        """
        value = _as_plain_str(value)
        if value and (value[0].isspace() or value[-1].isspace()):
            raise ValueError("URL signal value must already be trimmed")
        self._value = value

    @classmethod
    def fromStr(cls, signal_str: str) -> t.Self:
        """
        Apply legacy string validation without parsing or normalizing the URL.

        Raw empty input is rejected, even though nonempty whitespace-only input
        still serializes to an empty string.
        """
        return cls(cls.validate_signal_str(signal_str))

    def __setattr__(self, name: str, value: object) -> None:
        if name == "_value" and hasattr(self, "_value"):
            raise AttributeError("URL signal value is read-only")
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        if name == "_value":
            raise AttributeError("URL signal value is read-only")
        super().__delattr__(name)

    def __str__(self) -> str:
        return self._value

    @classmethod
    def validate_signal_str(cls, signal_str: str) -> str:
        return super().validate_signal_str(_as_plain_str(signal_str))

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [URLContent]

    @classmethod
    def get_index_cls(cls) -> t.Type[signal_base.TrivialSignalTypeIndex]:
        # TODO - There are a lot more considerations than this
        #        as well as normalizations that could be applied
        return signal_base.TrivialSignalTypeIndex

    @classmethod
    def matches_str(
        cls, signal: str, haystack: str
    ) -> signal_base.SignalComparisonResult:
        # TODO - normalization
        return signal_base.SignalComparisonResult.from_bool_only(signal == haystack)

    @classmethod
    def get_random_signal(cls, rng: random.Random | None = None) -> str:
        """Generate a synthetic HTTPS URL on the reserved example.invalid domain."""
        source = rng if rng is not None else random
        return f"https://example.invalid/{source.getrandbits(64):016x}"

    @staticmethod
    def get_examples() -> t.List[str]:
        return ["https://developers.facebook.com/docs/threat-exchange/reference/apis/"]

    @classmethod
    def normalize_fb_threatexchange_indicator(
        cls, tx_type: str, tx_indicator: str, tx_tag: t.Optional[str]
    ) -> str:
        if tx_type == "UNCLICKABLE_URL" and tx_indicator.startswith("[h]"):
            return f"h{tx_indicator[3:]}"
        return super().normalize_fb_threatexchange_indicator(
            tx_type, tx_indicator, tx_tag
        )
