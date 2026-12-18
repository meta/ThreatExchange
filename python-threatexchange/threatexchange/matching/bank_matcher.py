# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Match signals against banks, using an IBankStore and per-signal-type indices.

The indices map signals to bank content ids (as HMA's do). A lookup:
1. Queries each signal type's index with the input's signal for that type.
2. Drops content that is disabled (BankContentConfig.enabled).
3. Drops content whose bank loses the coin flip on matching_enabled_ratio.
   There is one draw per query, shared by every bank, as in HMA's lookup().
4. Drops matches in banks that the ignore policy says are suppressed by a
   bank the input hit.

Ignore banks are a convention of the caller (the CLI's are in
cli/bank_names.py), so the policy is passed in rather than built in here.
"""

from dataclasses import dataclass
import random
import typing as t

from threatexchange.signal_type.index import SignalSimilarityInfo, SignalTypeIndex
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.storage.interfaces import IBankStore

# bank name -> the names of the banks whose hits suppress its matches.
IgnorePolicy = t.Callable[[str], t.Iterable[str]]
# signal type -> its index, or None if it has none (its signal is skipped).
GetIndex = t.Callable[[t.Type[SignalType]], t.Optional[SignalTypeIndex[int]]]


def no_ignore_banks(bank_name: str) -> t.Iterable[str]:
    """The default IgnorePolicy: nothing is suppressed."""
    return ()


@dataclass(frozen=True)
class BankMatch:
    bank_content_id: int
    signal_type: t.Type[SignalType]
    similarity_info: SignalSimilarityInfo


class BankMatcher:
    def __init__(
        self,
        banks: IBankStore,
        get_index: GetIndex,
        ignore_policy: IgnorePolicy = no_ignore_banks,
    ) -> None:
        self.banks = banks
        self.get_index = get_index
        self.ignore_policy = ignore_policy

    def match(
        self,
        signals: t.Mapping[t.Type[SignalType], str],
        *,
        seed: t.Optional[t.Union[int, str]] = None,
    ) -> t.Dict[str, t.List[BankMatch]]:
        """
        Return the matches for the input's signals, by bank name.

        The seed makes the bank coin flip repeatable: pass something derived
        from the content (for example one of its hashes) so that the same
        content gets the same result every time. Without a seed, the draw is
        random.

        Ignore banks are filtered like any other bank (disabled content and
        lost coin flips don't suppress anything), and a hit on any signal type
        suppresses matches from every signal type. Whether an ignore bank's
        own hits are reported is up to the policy: a bank in its own policy
        list suppresses itself.
        """
        # A content id that hits through several signal types is reported
        # once per signal type.
        hits: t.Dict[int, t.List[BankMatch]] = {}
        for signal_type, signal in signals.items():
            index = self.get_index(signal_type)
            if index is None:
                continue
            seen: t.Set[int] = set()
            for index_match in index.query(signal):
                content_id = index_match.metadata
                # Each content holds one signal per type, so a repeat here
                # would be the index returning the same entry twice.
                if content_id in seen:
                    continue
                seen.add(content_id)
                hits.setdefault(content_id, []).append(
                    BankMatch(content_id, signal_type, index_match.similarity_info)
                )
        if not hits:
            return {}

        # random() is in [0, 1), so a ratio of 0.0 never matches and 1.0
        # always does. HMA compares with ratio >= coinflip, which lets 0.0
        # through on a draw of exactly 0.0.
        coinflip = random.Random(seed).random()
        by_bank: t.Dict[str, t.List[BankMatch]] = {}
        for content in self.banks.bank_content_get(hits):
            if not content.enabled:
                continue
            if not coinflip < content.bank.matching_enabled_ratio:
                continue
            by_bank.setdefault(content.bank.name, []).extend(hits[content.id])

        return {
            bank_name: matches
            for bank_name, matches in by_bank.items()
            if not any(b in by_bank for b in self.ignore_policy(bank_name))
        }
