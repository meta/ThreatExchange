# Copyright (c) Meta Platforms, Inc. and affiliates.

import dataclasses
import json
import typing as t

import pytest

from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.signal_type.tests.signal_type_test_helper import (
    SignalTypeAutoTest,
    THashCompareCase,
    THashValidateCase,
)

pytest.importorskip("vpdq")

from threatexchange.extensions.vpdq.vpdq import VPDQSignal  # noqa: E402
from threatexchange.extensions.vpdq.vpdq_index import VPDQSimilarityInfo  # noqa: E402
from threatexchange.extensions.vpdq.vpdq_util import VpdqCompactFeature  # noqa: E402

# 256 bits apart, so frames with them never match
PDQ_A = "a" * 64
PDQ_B = "5" * 64


def _sig(*frames: str) -> str:
    return json.dumps(list(frames))


class TestVPDQSignal(SignalTypeAutoTest):
    TYPE = VPDQSignal

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        a0 = _sig(f"{PDQ_A},100,0.0")
        return [
            a0,
            _sig(f"{PDQ_A},100,0.0", f"{PDQ_B},90,1.5"),
            (_sig(f"{PDQ_A.upper()},100,0.0"), a0),
            # Whatever bytes.fromhex() accepts, as for PdqSignal
            (_sig(f"{' '.join(['aa'] * 32)},100,0.0"), a0),
            (json.dumps([f"{PDQ_A},100,0.0"], indent=2), a0),
            (_sig(f"{PDQ_A},100,0"), a0),
            # Timestamps keep 3 decimal places, not 3 significant digits
            _sig(f"{PDQ_A},100,123.456"),
            (_sig(f"{PDQ_A},100,20.4333333"), _sig(f"{PDQ_A},100,20.433")),
            (_sig(f"{PDQ_A},100,1e2"), _sig(f"{PDQ_A},100,100.0")),
            # Earlier versions wrote this for 123.456, which still parses
            (_sig(f"{PDQ_A},100,1.23e+02"), _sig(f"{PDQ_A},100,123.0")),
            ("", ValueError),
            ("[]", ValueError),  # No frames
            ("{}", ValueError),
            ("123", ValueError),
            ("[1]", ValueError),
            ('"x"', ValueError),
            ("not json", ValueError),
            (_sig(f"{PDQ_A},100"), ValueError),
            (_sig(f"{PDQ_A},100,0.0,0"), ValueError),
            (_sig(f"{PDQ_A},101,0.0"), ValueError),
            (_sig(f"{PDQ_A},-1,0.0"), ValueError),
            (_sig(f"{PDQ_A},100,-1.0"), ValueError),
            (_sig(f"{PDQ_A},100,nan"), ValueError),
            (_sig(f"{PDQ_A},100,inf"), ValueError),
            (_sig(f"{PDQ_A[1:]},100,0.0"), ValueError),
            (_sig(f"{PDQ_A[2:]},100,0.0"), ValueError),
            (_sig(f"{PDQ_A}aa,100,0.0"), ValueError),
            (_sig(f"{'g' * 64},100,0.0"), ValueError),
            # int(x, 16) would accept these
            (_sig(f"0x{PDQ_A[2:]},100,0.0"), ValueError),
            (_sig(f"+{PDQ_A[1:]},100,0.0"), ValueError),
        ]

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        a = _sig(f"{PDQ_A},100,0.0")
        b = _sig(f"{PDQ_B},100,0.0")
        return [
            (a, a, True, VPDQSimilarityInfo(100.0, 100.0)),
            (a, b, False, VPDQSimilarityInfo(0.0, 0.0)),
        ]


def test_instance_fields() -> None:
    signal = VPDQSignal.fromStr(_sig(f"{PDQ_A.upper()},100,0", f"{PDQ_B},90,1.5"))
    assert signal == VPDQSignal(
        (VpdqCompactFeature(PDQ_A, 100, 0.0), VpdqCompactFeature(PDQ_B, 90, 1.5))
    )
    assert hash(signal) == hash(VPDQSignal.fromStr(str(signal)))
    with pytest.raises(dataclasses.FrozenInstanceError):
        signal.features[0].quality = 0  # type: ignore[misc]
    with pytest.raises(ValueError):
        VPDQSignal(())
    with pytest.raises(ValueError):
        VPDQSignal((VpdqCompactFeature(PDQ_A[2:], 100, 0.0),))


def test_label(te_cli: ThreatExchangeCLIE2eHelper) -> None:
    """tx label needs fromStr(), to match the signal"""
    te_cli.cli_call(
        "tx", "config", "extensions", "add", "threatexchange.extensions.vpdq.manifest"
    )
    te_cli.cli_call("tx", "fetch")
    example = VPDQSignal.get_examples()[0]
    key = json.dumps(["vpdq", example])
    te_cli.assert_cli_output(
        ("tx", "label", "confirmed", "-S", "vpdq", example),
        f"SAMPLE_SIGNALS {key} POSITIVE_CLASS",
    )
