# Copyright (c) Meta Platforms, Inc. and affiliates.
from threatexchange.signal_type.pdq.pdq_utils import PDQ_HEX_STR_LEN


def get_zero_hash() -> str:
    """Return a pdq hash hex str that is zero for every byte"""
    return "0" * PDQ_HEX_STR_LEN
