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

    def __init__(self, signal_str: str) -> None:
        """
        Apply legacy string validation without parsing or normalizing the URL.

        A whitespace-only input still serializes to an empty string. This is
        the one legacy exception to round-tripping: empty input is rejected.
        """
        if not isinstance(signal_str, str):
            raise TypeError("URL signal must be a string")
        self._value = super().validate_signal_str(signal_str)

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
        return str(cls(signal_str))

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
