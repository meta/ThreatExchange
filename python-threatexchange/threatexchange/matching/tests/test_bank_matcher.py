# Copyright (c) Meta Platforms, Inc. and affiliates.

import random
import time
import typing as t

import pytest

from threatexchange.matching.bank_matcher import (
    BankMatch,
    BankMatcher,
    IgnorePolicy,
    no_ignore_banks,
)
from threatexchange.signal_type.index import (
    IndexMatch,
    SignalSimilarityInfoWithIntDistance,
    SignalTypeIndex,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.signal_base import (
    SignalType,
    TrivialSignalTypeIndex,
)
from threatexchange.storage.interfaces import (
    BankConfig,
    BankContentConfig,
    BankContentIterationItem,
    IBankStore,
    SignalTypeIndexBuildCheckpoint,
)

MD5 = "a" * 32
OTHER_MD5 = "b" * 32
SHA256 = "c" * 64


class FakeBankStore(IBankStore):
    """In-memory IBankStore holding just what BankMatcher reads."""

    def __init__(self) -> None:
        self.banks: t.Dict[str, BankConfig] = {}
        self.contents: t.Dict[int, BankContentConfig] = {}
        self.signals: t.Dict[int, t.Dict[t.Type[SignalType], str]] = {}

    def get_banks(self) -> t.Mapping[str, BankConfig]:
        return self.banks

    def bank_update(
        self,
        bank: BankConfig,
        *,
        create: bool = False,
        rename_from: t.Optional[str] = None,
    ) -> None:
        self.banks[bank.name] = bank

    def bank_delete(self, name: str) -> None:
        raise NotImplementedError

    def bank_content_get(self, id: t.Iterable[int]) -> t.Sequence[BankContentConfig]:
        return [self.contents[i] for i in id if i in self.contents]

    def bank_content_get_signals(
        self, id: t.Iterable[int]
    ) -> t.Dict[int, t.Dict[str, str]]:
        raise NotImplementedError

    def bank_content_update(self, val: BankContentConfig) -> None:
        self.contents[val.id] = val

    def bank_add_content(
        self,
        bank_name: str,
        content_signals: t.Dict[t.Type[SignalType], str],
        config: t.Optional[BankContentConfig] = None,
    ) -> int:
        content_id = len(self.contents) + 1
        self.contents[content_id] = BankContentConfig(
            id=content_id,
            disable_until_ts=(
                BankContentConfig.ENABLED if config is None else config.disable_until_ts
            ),
            collab_metadata={},
            original_media_uri=None,
            bank=self.banks[bank_name],
        )
        self.signals[content_id] = content_signals
        return content_id

    def bank_remove_content(self, bank_name: str, content_id: int) -> int:
        raise NotImplementedError

    def get_current_index_build_target(
        self, signal_type: t.Type[SignalType]
    ) -> SignalTypeIndexBuildCheckpoint:
        raise NotImplementedError

    def bank_yield_content(
        self,
        signal_type: t.Optional[t.Type[SignalType]] = None,
        batch_size: int = 100,
    ) -> t.Iterator[BankContentIterationItem]:
        raise NotImplementedError

    # Helpers for the tests
    def add_bank(self, name: str, ratio: float = 1.0) -> None:
        self.bank_update(BankConfig(name, ratio), create=True)

    def add(
        self, bank_name: str, signals: t.Dict[t.Type[SignalType], str], ts: int = 1
    ) -> int:
        cfg = BankContentConfig(0, ts, {}, None, self.banks[bank_name])
        return self.bank_add_content(bank_name, signals, cfg)

    def build_indices(self) -> t.Dict[t.Type[SignalType], SignalTypeIndex[int]]:
        indices: t.Dict[t.Type[SignalType], TrivialSignalTypeIndex[int]] = {}
        for content_id, signals in self.signals.items():
            for signal_type, signal in signals.items():
                indices.setdefault(signal_type, TrivialSignalTypeIndex()).add(
                    signal, content_id
                )
        return dict(indices)


def cli_ignore_policy(bank_name: str) -> t.List[str]:
    """X-IGNORE covers X and X-CONFIRMED, GLOBAL-IGNORE covers everything."""
    collab = bank_name.removesuffix("-CONFIRMED").removesuffix("-IGNORE")
    return [f"{collab}-IGNORE", "GLOBAL-IGNORE"]


def matcher(
    store: FakeBankStore, ignore_policy: IgnorePolicy = no_ignore_banks
) -> BankMatcher:
    return BankMatcher(store, store.build_indices().get, ignore_policy)


def ids(result: t.Dict[str, t.List[BankMatch]]) -> t.Dict[str, t.List[int]]:
    return {bank: [m.bank_content_id for m in ms] for bank, ms in result.items()}


@pytest.fixture
def store() -> FakeBankStore:
    store = FakeBankStore()
    for name in ("A", "A-CONFIRMED", "A-IGNORE", "B", "GLOBAL-IGNORE"):
        store.add_bank(name)
    return store


def test_index_match(store: FakeBankStore) -> None:
    a = store.add("A", {VideoMD5Signal: MD5})
    b = store.add("B", {VideoMD5Signal: MD5, VideoSHA256Signal: SHA256})
    store.add("B", {VideoMD5Signal: OTHER_MD5})

    result = matcher(store).match({VideoMD5Signal: MD5})
    assert ids(result) == {"A": [a], "B": [b]}
    assert {m.signal_type for ms in result.values() for m in ms} == {VideoMD5Signal}
    assert matcher(store).match({VideoMD5Signal: "f" * 32}) == {}


def test_match_on_several_signal_types(store: FakeBankStore) -> None:
    b = store.add("B", {VideoMD5Signal: MD5, VideoSHA256Signal: SHA256})
    result = matcher(store).match({VideoMD5Signal: MD5, VideoSHA256Signal: SHA256})
    assert [(m.bank_content_id, m.signal_type) for m in result["B"]] == [
        (b, VideoMD5Signal),
        (b, VideoSHA256Signal),
    ]


def test_signal_type_without_index_is_skipped(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    m = matcher(store)
    assert m.match({VideoSHA256Signal: SHA256}) == {}


def test_similarity_info_is_kept(store: FakeBankStore) -> None:
    class DistanceIndex(SignalTypeIndex[int]):
        def query(self, query: str) -> t.List[IndexMatch[int]]:
            info = SignalSimilarityInfoWithIntDistance(5)
            return [IndexMatch(info, content_id), IndexMatch(info, content_id)]

    content_id = store.add("A", {VideoMD5Signal: MD5})
    result = BankMatcher(store, lambda _: DistanceIndex()).match({VideoMD5Signal: MD5})
    # The repeated index entry is reported once
    assert result == {
        "A": [
            BankMatch(
                content_id, VideoMD5Signal, SignalSimilarityInfoWithIntDistance(5)
            )
        ]
    }
    assert result["A"][0].similarity_info.pretty_str() == "5"


def test_content_deleted_since_index_build(store: FakeBankStore) -> None:
    content_id = store.add("A", {VideoMD5Signal: MD5})
    m = matcher(store)
    del store.contents[content_id]
    assert m.match({VideoMD5Signal: MD5}) == {}


@pytest.mark.parametrize(
    ("disable_until_ts", "matches"),
    [
        (BankContentConfig.ENABLED, True),
        (BankContentConfig.DISABLED, False),
        (int(time.time()) + 3600, False),
        (int(time.time()) - 3600, True),
    ],
)
def test_content_enabled(
    store: FakeBankStore, disable_until_ts: int, matches: bool
) -> None:
    store.add("A", {VideoMD5Signal: MD5}, ts=disable_until_ts)
    store.add("B", {VideoMD5Signal: MD5})
    result = matcher(store).match({VideoMD5Signal: MD5})
    assert ("A" in result) == matches
    assert "B" in result


@pytest.mark.parametrize("seed", [None, 0, 1, "x" * 32])
def test_bank_ratio_extremes(store: FakeBankStore, seed: t.Any) -> None:
    store.add_bank("OFF", 0.0)
    store.add_bank("ON", 1.0)
    store.add("OFF", {VideoMD5Signal: MD5})
    store.add("ON", {VideoMD5Signal: MD5})
    assert set(matcher(store).match({VideoMD5Signal: MD5}, seed=seed)) == {"ON"}


def test_bank_ratio_seeded(store: FakeBankStore) -> None:
    store.add_bank("HALF", 0.5)
    store.add("HALF", {VideoMD5Signal: MD5})
    m = matcher(store)

    def matched(seed: t.Union[int, str]) -> bool:
        return "HALF" in m.match({VideoMD5Signal: MD5}, seed=seed)

    # Repeated queries with a seed agree
    for seed in range(20):
        assert len({matched(seed) for _ in range(5)}) == 1
    # The seed drives the draw
    for seed in range(20):
        assert matched(seed) == (random.Random(seed).random() < 0.5)
    # Both outcomes happen across seeds
    assert {matched(seed) for seed in range(20)} == {True, False}


def test_one_draw_per_query(store: FakeBankStore) -> None:
    store.add_bank("LOW", 0.3)
    store.add_bank("HIGH", 0.7)
    store.add("LOW", {VideoMD5Signal: MD5})
    store.add("HIGH", {VideoMD5Signal: MD5})
    m = matcher(store)
    for seed in range(50):
        result = m.match({VideoMD5Signal: MD5}, seed=seed)
        # A draw low enough for the 0.3 bank is low enough for the 0.7 one
        if "LOW" in result:
            assert "HIGH" in result


def test_no_ignore_policy_reports_ignore_banks(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("A-IGNORE", {VideoMD5Signal: MD5})
    assert set(matcher(store).match({VideoMD5Signal: MD5})) == {"A", "A-IGNORE"}


def test_collab_ignore(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("A-CONFIRMED", {VideoMD5Signal: MD5})
    store.add("B", {VideoMD5Signal: MD5})
    m = matcher(store, cli_ignore_policy)
    assert set(m.match({VideoMD5Signal: MD5})) == {"A", "A-CONFIRMED", "B"}

    store.add("A-IGNORE", {VideoMD5Signal: MD5})
    m = matcher(store, cli_ignore_policy)
    # The ignore bank suppresses itself too under this policy
    assert set(m.match({VideoMD5Signal: MD5})) == {"B"}


def test_global_ignore(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("A-CONFIRMED", {VideoMD5Signal: MD5})
    store.add("B", {VideoMD5Signal: MD5})
    store.add("GLOBAL-IGNORE", {VideoMD5Signal: MD5})
    assert matcher(store, cli_ignore_policy).match({VideoMD5Signal: MD5}) == {}


def test_ignore_hit_on_other_signal_type(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("B", {VideoMD5Signal: MD5})
    store.add("A-IGNORE", {VideoSHA256Signal: SHA256})
    m = matcher(store, cli_ignore_policy)
    assert set(m.match({VideoMD5Signal: MD5})) == {"A", "B"}
    result = m.match({VideoMD5Signal: MD5, VideoSHA256Signal: SHA256})
    assert set(result) == {"B"}


def test_ignore_hit_must_pass_filters(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("A-IGNORE", {VideoMD5Signal: MD5}, ts=BankContentConfig.DISABLED)
    store.add_bank("OFF-IGNORE", 0.0)
    store.add_bank("OFF")
    store.add("OFF", {VideoMD5Signal: MD5})
    store.add("OFF-IGNORE", {VideoMD5Signal: MD5})
    result = matcher(store, cli_ignore_policy).match({VideoMD5Signal: MD5})
    assert set(result) == {"A", "OFF"}
