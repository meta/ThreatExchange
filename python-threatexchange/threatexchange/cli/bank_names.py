# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Naming conventions for collaborations and the banks the CLI curates for them.

Each collaboration can have a <NAME>-CONFIRMED and a <NAME>-IGNORE bank.
GLOBAL-IGNORE applies to every collaboration, so GLOBAL is reserved.

The names are only a convention: what an ignore bank applies to is stored in
its BankConfig.suppresses, which ignore_bank() sets.
"""

import re
import typing as t

from threatexchange.exchanges.collab_config import CollaborationConfigBase
from threatexchange.storage.interfaces import BankConfig

GLOBAL = "GLOBAL"
CONFIRMED_SUFFIX = "-CONFIRMED"
IGNORE_SUFFIX = "-IGNORE"

_EXCHANGE_NAME_RE = re.compile(r"[A-Z0-9_]+")


def validate_exchange_name(name: str) -> None:
    """Raise ValueError if name can't be used for a new collaboration."""
    if not _EXCHANGE_NAME_RE.fullmatch(name):
        raise ValueError(
            f"Invalid collaboration name {name!r}: "
            "use only uppercase letters, digits and underscores"
        )
    if name == GLOBAL:
        raise ValueError(f"{GLOBAL!r} is reserved and can't name a collaboration")


def confirmed_bank_name(collab: CollaborationConfigBase) -> str:
    return f"{collab.name}{CONFIRMED_SUFFIX}"


def ignore_bank_name(collab: t.Optional[CollaborationConfigBase]) -> str:
    """The ignore bank for a collaboration, or the global one for None."""
    return f"{GLOBAL if collab is None else collab.name}{IGNORE_SUFFIX}"


def confirmed_bank(collab: CollaborationConfigBase) -> BankConfig:
    """The config to create a collaboration's confirmed bank with."""
    return BankConfig(confirmed_bank_name(collab), 1.0)


def ignore_bank(collab: t.Optional[CollaborationConfigBase]) -> BankConfig:
    """
    The config to create a collaboration's ignore bank with.

    It suppresses the collaboration's own bank and its confirmed bank. The
    global one, for None, suppresses every bank.
    """
    return BankConfig(
        ignore_bank_name(collab),
        1.0,
        suppresses=(
            {BankConfig.ALL_BANKS}
            if collab is None
            else {collab.name, confirmed_bank_name(collab)}
        ),
    )
