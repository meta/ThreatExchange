# Copyright (c) Meta Platforms, Inc. and affiliates.

import pathlib
import random
import time
import typing as t

from PIL import Image
import pytest

from threatexchange.classifier.classifier import ClassificationResult
from threatexchange.classifier.signal_type_match import (
    BankMatch,
    BankMatchInfo,
    SignalTypeMatchClassifier,
)
from threatexchange.content_type.content_base import ContentType, FileBackedContent
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.signals import SignalsContent, get_signal
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type.index import (
    IndexMatch,
    SignalSimilarityInfoWithIntDistance,
    SignalTypeIndex,
)
from threatexchange.signal_type.md5 import VideoMD5Signal
from threatexchange.signal_type.pdq.signal import PdqSignal
from threatexchange.signal_type.raw_text import RawTextSignal
from threatexchange.signal_type.sha256 import VideoSHA256Signal
from threatexchange.signal_type.signal_base import (
    FileHasher,
    SignalType,
    SimpleSignalType,
    TrivialSignalTypeIndex,
)
from threatexchange.signal_type.url import URLSignal
from threatexchange.signal_type.url_md5 import UrlMD5Signal
from threatexchange.storage.interfaces import (
    BankConfig,
    BankContentConfig,
    BankContentIterationItem,
    ContentTypeConfig,
    IBankStore,
    IContentTypeConfigStore,
    ISignalTypeConfigStore,
    ISignalTypeIndexStore,
    SignalIndexAndCheckpoint,
    SignalTypeConfig,
    SignalTypeIndexBuildCheckpoint,
)

MD5 = "a" * 32
OTHER_MD5 = "b" * 32
SHA256 = "c" * 64


class FakeBankStore(IBankStore):
    """In-memory IBankStore holding just what the classifier reads."""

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
        after: t.Optional[SignalTypeIndexBuildCheckpoint] = None,
        until: t.Optional[SignalTypeIndexBuildCheckpoint] = None,
    ) -> t.Iterator[BankContentIterationItem]:
        raise NotImplementedError

    # Helpers for the tests
    def add_bank(
        self, name: str, ratio: float = 1.0, suppresses: t.Iterable[str] = ()
    ) -> None:
        self.bank_update(BankConfig(name, ratio, set(suppresses)), create=True)

    def add(
        self, bank_name: str, signals: t.Dict[t.Type[SignalType], str], ts: int = 1
    ) -> int:
        cfg = BankContentConfig(0, ts, {}, None, self.banks[bank_name])
        return self.bank_add_content(bank_name, signals, cfg)

    def build_indices(self) -> t.Dict[t.Type[SignalType], SignalTypeIndex[int]]:
        entries: t.Dict[t.Type[SignalType], t.List[t.Tuple[str, int]]] = {}
        for content_id, signals in self.signals.items():
            for signal_type, signal in signals.items():
                entries.setdefault(signal_type, []).append((signal, content_id))
        return {s: s.get_index_cls().build(e) for s, e in entries.items()}


class FakeIndexStore(ISignalTypeIndexStore):
    def __init__(
        self, indices: t.Mapping[t.Type[SignalType], SignalTypeIndex[int]]
    ) -> None:
        self.indices = indices

    def get_current_signal_type_index(
        self, signal_type: t.Type[SignalType]
    ) -> t.Optional[SignalIndexAndCheckpoint]:
        index = self.indices.get(signal_type)
        if index is None:
            return None
        return SignalIndexAndCheckpoint(
            index, SignalTypeIndexBuildCheckpoint.get_empty()
        )

    def store_signal_type_index(
        self,
        signal_type: t.Type[SignalType],
        index: SignalTypeIndex,
        checkpoint: SignalTypeIndexBuildCheckpoint,
    ) -> None:
        raise NotImplementedError


class FakeSignalTypeStore(ISignalTypeConfigStore):
    def __init__(
        self,
        signal_types: t.Iterable[t.Type[SignalType]],
        ratios: t.Mapping[t.Type[SignalType], float] = {},
    ) -> None:
        self.configs = {
            s.get_name(): SignalTypeConfig(ratios.get(s, 1.0), s) for s in signal_types
        }

    def get_signal_type_configs(self) -> t.Mapping[str, SignalTypeConfig]:
        return self.configs

    def _create_or_update_signal_type_override(
        self, signal_type: str, enabled_ratio: float
    ) -> None:
        raise NotImplementedError


class FakeContentTypeStore(IContentTypeConfigStore):
    def __init__(
        self,
        content_types: t.Iterable[t.Type[ContentType]],
        disabled: t.Container[t.Type[ContentType]] = (),
    ) -> None:
        self.configs = {
            c.get_name(): ContentTypeConfig(c not in disabled, c) for c in content_types
        }

    def get_content_type_configs(self) -> t.Mapping[str, ContentTypeConfig]:
        return self.configs


ALL_CONTENT_TYPES: t.List[t.Type[ContentType]] = [
    FileContent,
    PhotoContent,
    TextContent,
    URLContent,
    VideoContent,
]
ALL_SIGNAL_TYPES: t.List[t.Type[SignalType]] = [
    PdqSignal,
    RawTextSignal,
    URLSignal,
    UrlMD5Signal,
    VideoMD5Signal,
    VideoSHA256Signal,
]


def matcher(
    store: FakeBankStore,
    signal_types: t.Iterable[t.Type[SignalType]] = ALL_SIGNAL_TYPES,
    content_types: t.Iterable[t.Type[ContentType]] = ALL_CONTENT_TYPES,
    disabled_content: t.Container[t.Type[ContentType]] = (),
    ratios: t.Mapping[t.Type[SignalType], float] = {},
) -> SignalTypeMatchClassifier:
    return SignalTypeMatchClassifier(
        FakeSignalTypeStore(signal_types, ratios),
        FakeContentTypeStore(content_types, disabled_content),
        FakeIndexStore(store.build_indices()),
        store,
    )


def ids(result: ClassificationResult[BankMatchInfo]) -> t.Dict[str, t.List[int]]:
    assert all(i.is_match for i in result.labels.values())
    return {
        bank: [m.bank_content_id for m in info.matches]
        for bank, info in result.labels.items()
    }


def summary(result: ClassificationResult[BankMatchInfo]) -> t.Tuple[t.Any, str]:
    """For comparing results: a similarity info without a distance has no =="""
    return ids(result), str(result)


@pytest.fixture
def store() -> FakeBankStore:
    store = FakeBankStore()
    for name in ("A", "A-CONFIRMED", "B"):
        store.add_bank(name)
    store.add_bank("A-IGNORE", suppresses=["A", "A-CONFIRMED"])
    store.add_bank("GLOBAL-IGNORE", suppresses=[BankConfig.ALL_BANKS])
    return store


def test_index_match(store: FakeBankStore) -> None:
    a = store.add("A", {VideoMD5Signal: MD5})
    b = store.add("B", {VideoMD5Signal: MD5, VideoSHA256Signal: SHA256})
    store.add("B", {VideoMD5Signal: OTHER_MD5})

    result = matcher(store).match_signals([VideoMD5Signal.fromStr(MD5)])
    assert ids(result) == {"A": [a], "B": [b]}
    assert {m.signal_type for i in result.labels.values() for m in i.matches} == {
        VideoMD5Signal
    }
    assert matcher(store).match_signals([VideoMD5Signal.fromStr("f" * 32)]).labels == {}


def test_match_on_several_signal_types(store: FakeBankStore) -> None:
    b = store.add("B", {VideoMD5Signal: MD5, VideoSHA256Signal: SHA256})
    result = matcher(store).match_signals(
        [VideoMD5Signal.fromStr(MD5), VideoSHA256Signal.fromStr(SHA256)]
    )
    assert [(m.bank_content_id, m.signal_type) for m in result.labels["B"].matches] == [
        (b, VideoMD5Signal),
        (b, VideoSHA256Signal),
    ]


def test_signals_can_be_any_iterable(store: FakeBankStore) -> None:
    a = store.add("A", {VideoMD5Signal: MD5})
    signals = (VideoMD5Signal.fromStr(s) for s in [MD5])
    assert ids(matcher(store).match_signals(signals)) == {"A": [a]}


def test_two_signals_of_one_type_raise(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    with pytest.raises(ValueError, match="More than one video_md5 signal"):
        matcher(store).match_signals(
            [VideoMD5Signal.fromStr(MD5), VideoMD5Signal.fromStr(OTHER_MD5)]
        )


def test_signal_type_without_index_is_skipped(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    m = matcher(store)
    assert m.match_signals([VideoSHA256Signal.fromStr(SHA256)]).labels == {}


class DistanceIndex(SignalTypeIndex[int]):
    """Returns the same (distance, content id) matches for every query."""

    def __init__(self, matches: t.List[t.Tuple[int, int]]) -> None:
        self.matches = matches

    def query(self, query: str) -> t.List[IndexMatch[int]]:
        return [
            IndexMatch(SignalSimilarityInfoWithIntDistance(dist), content_id)
            for dist, content_id in self.matches
        ]


def test_similarity_info_is_kept(store: FakeBankStore) -> None:
    content_id = store.add("A", {VideoMD5Signal: MD5})
    index = DistanceIndex([(5, content_id), (5, content_id)])
    result = SignalTypeMatchClassifier(
        FakeSignalTypeStore(ALL_SIGNAL_TYPES),
        FakeContentTypeStore([]),
        FakeIndexStore({VideoMD5Signal: index}),
        store,
    ).match_signals([VideoMD5Signal.fromStr(MD5)])
    # The repeated index entry is reported once
    assert result.labels == {
        "A": BankMatchInfo(
            True,
            [
                BankMatch(
                    content_id, VideoMD5Signal, SignalSimilarityInfoWithIntDistance(5)
                )
            ],
        )
    }


def test_result_str(store: FakeBankStore) -> None:
    far = store.add("A", {})
    near = store.add("A", {})
    exact = store.add("A", {VideoSHA256Signal: SHA256})
    indices: t.Dict[t.Type[SignalType], SignalTypeIndex[int]] = {
        **store.build_indices(),
        VideoMD5Signal: DistanceIndex([(12, far), (2, near)]),
    }
    result = SignalTypeMatchClassifier(
        FakeSignalTypeStore(ALL_SIGNAL_TYPES),
        FakeContentTypeStore([]),
        FakeIndexStore(indices),
        store,
    ).match_signals([VideoMD5Signal.fromStr(MD5), VideoSHA256Signal.fromStr(SHA256)])
    assert ids(result) == {"A": [far, near, exact]}
    assert str(result) == "A(video_md5:2/video_sha256)"


def test_result_str_unordered_similarity(store: FakeBankStore) -> None:
    # RawTextDistance doesn't support <
    store.add("A", {RawTextSignal: "hello there, friend"})
    store.add("A", {RawTextSignal: "hello there, friend"})
    result = matcher(store).classify(TextContent.fromStr("hello there, friend"))
    assert str(result) == "A(raw_text:100%)"


def test_content_deleted_since_index_build(store: FakeBankStore) -> None:
    content_id = store.add("A", {VideoMD5Signal: MD5})
    m = matcher(store)
    del store.contents[content_id]
    assert m.match_signals([VideoMD5Signal.fromStr(MD5)]).labels == {}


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
    result = matcher(store).match_signals([VideoMD5Signal.fromStr(MD5)])
    assert ("A" in result.labels) == matches
    assert "B" in result.labels


@pytest.mark.parametrize("seed", [None, 0, 1, "x" * 32])
def test_bank_ratio_extremes(store: FakeBankStore, seed: t.Any) -> None:
    store.add_bank("OFF", 0.0)
    store.add_bank("ON", 1.0)
    store.add("OFF", {VideoMD5Signal: MD5})
    store.add("ON", {VideoMD5Signal: MD5})
    assert set(
        matcher(store).match_signals([VideoMD5Signal.fromStr(MD5)], seed=seed).labels
    ) == {"ON"}


def test_bank_ratio_seeded(store: FakeBankStore) -> None:
    store.add_bank("HALF", 0.5)
    store.add("HALF", {VideoMD5Signal: MD5})
    m = matcher(store)

    def matched(seed: t.Union[int, str]) -> bool:
        return (
            "HALF" in m.match_signals([VideoMD5Signal.fromStr(MD5)], seed=seed).labels
        )

    # Repeated queries with a seed agree
    for seed in range(20):
        assert len({matched(seed) for _ in range(5)}) == 1
    # The seed drives the draw
    for seed in range(20):
        assert matched(seed) == (random.Random(seed).random() < 0.5)
    # Both outcomes happen across seeds
    assert {matched(seed) for seed in range(20)} == {True, False}


def test_default_seed_is_from_signals(store: FakeBankStore) -> None:
    store.add_bank("HALF", 0.5)
    texts = [TextContent.fromStr(f"some text, number {i}") for i in range(20)]
    for v in texts:
        store.add("HALF", {RawTextSignal: v.value})
    m = matcher(store)
    # SHA256 has no index, so it doesn't affect the draw
    results = [
        m.match_signals(
            [RawTextSignal.fromStr(v.value), VideoSHA256Signal.fromStr(SHA256)]
        )
        for v in texts
    ]
    assert results == [m.classify(v) for v in texts]
    assert {r.has_match for r in results} == {True, False}


def test_one_draw_per_query(store: FakeBankStore) -> None:
    store.add_bank("LOW", 0.3)
    store.add_bank("HIGH", 0.7)
    store.add("LOW", {VideoMD5Signal: MD5})
    store.add("HIGH", {VideoMD5Signal: MD5})
    m = matcher(store)
    for seed in range(50):
        result = m.match_signals([VideoMD5Signal.fromStr(MD5)], seed=seed)
        # A draw low enough for the 0.3 bank is low enough for the 0.7 one
        if "LOW" in result.labels:
            assert "HIGH" in result.labels


def test_only_suppresses_matters_not_the_name(store: FakeBankStore) -> None:
    store.add_bank("B-IGNORE")
    store.add_bank("QUIET", suppresses=["A"])
    for name in ("A", "B", "B-IGNORE", "QUIET"):
        store.add(name, {VideoMD5Signal: MD5})
    result = matcher(store).match_signals([VideoMD5Signal.fromStr(MD5)])
    assert set(result.labels) == {"B", "B-IGNORE"}


def test_ignore_banks_are_not_reported(store: FakeBankStore) -> None:
    store.add_bank("DANGLING", suppresses=["MISSING"])
    store.add("DANGLING", {VideoMD5Signal: MD5})
    m = matcher(store)
    assert m.match_signals([VideoMD5Signal.fromStr(MD5)]).labels == {}
    store.add("B", {VideoMD5Signal: MD5})
    m = matcher(store)
    assert set(m.match_signals([VideoMD5Signal.fromStr(MD5)]).labels) == {"B"}


def test_collab_ignore(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("A-CONFIRMED", {VideoMD5Signal: MD5})
    store.add("B", {VideoMD5Signal: MD5})
    m = matcher(store)
    assert set(m.match_signals([VideoMD5Signal.fromStr(MD5)]).labels) == {
        "A",
        "A-CONFIRMED",
        "B",
    }

    store.add("A-IGNORE", {VideoMD5Signal: MD5})
    m = matcher(store)
    assert set(m.match_signals([VideoMD5Signal.fromStr(MD5)]).labels) == {"B"}


def test_global_ignore(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("A-CONFIRMED", {VideoMD5Signal: MD5})
    store.add("B", {VideoMD5Signal: MD5})
    store.add("GLOBAL-IGNORE", {VideoMD5Signal: MD5})
    # It also applies to banks created after it
    store.add_bank("LATER")
    store.add("LATER", {VideoMD5Signal: MD5})
    assert matcher(store).match_signals([VideoMD5Signal.fromStr(MD5)]).labels == {}


def test_without_applying_ignore_banks(store: FakeBankStore) -> None:
    store.add_bank("OFF", 0.0)
    for bank in ("A", "A-IGNORE", "GLOBAL-IGNORE", "OFF"):
        store.add(bank, {VideoMD5Signal: MD5})
    store.add("B", {VideoMD5Signal: MD5}, ts=BankContentConfig.DISABLED)
    result = matcher(store).match_signals(
        [VideoMD5Signal.fromStr(MD5)], apply_ignore_banks=False
    )
    # Disabled content and banks still don't match
    assert set(result.labels) == {"A", "A-IGNORE", "GLOBAL-IGNORE"}


def test_ignore_hit_on_other_signal_type(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("B", {VideoMD5Signal: MD5})
    store.add("A-IGNORE", {VideoSHA256Signal: SHA256})
    m = matcher(store)
    assert set(m.match_signals([VideoMD5Signal.fromStr(MD5)]).labels) == {"A", "B"}
    result = m.match_signals(
        [VideoMD5Signal.fromStr(MD5), VideoSHA256Signal.fromStr(SHA256)]
    )
    assert set(result.labels) == {"B"}


def test_ignore_hit_must_pass_filters(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    store.add("A-IGNORE", {VideoMD5Signal: MD5}, ts=BankContentConfig.DISABLED)
    store.add_bank("OFF-IGNORE", 0.0, suppresses=["OFF"])
    store.add_bank("OFF")
    store.add("OFF", {VideoMD5Signal: MD5})
    store.add("OFF-IGNORE", {VideoMD5Signal: MD5})
    result = matcher(store).match_signals([VideoMD5Signal.fromStr(MD5)])
    assert set(result.labels) == {"A", "OFF"}


def test_name() -> None:
    assert SignalTypeMatchClassifier.get_name() == "signal_type_match"


def test_supported_content_types(store: FakeBankStore) -> None:
    assert SignalTypeMatchClassifier.get_content_types() == [ContentType]
    # Nothing hashes FileContent
    assert set(matcher(store).get_supported_content_types()) == {
        PhotoContent,
        SignalsContent,
        TextContent,
        URLContent,
        VideoContent,
    }
    # Needs a signal type for the content type
    m = matcher(store, signal_types=[PdqSignal])
    assert m.get_supported_content_types() == [PhotoContent, SignalsContent]
    # Needs the content type to be installed and enabled
    m = matcher(store, content_types=[PhotoContent, TextContent])
    assert m.get_supported_content_types() == [
        PhotoContent,
        TextContent,
        SignalsContent,
    ]
    m = matcher(store, disabled_content=[PhotoContent, URLContent])
    assert m.get_supported_content_types() == [
        TextContent,
        VideoContent,
        SignalsContent,
    ]


def test_no_default_settings() -> None:
    with pytest.raises(NotImplementedError, match="stores"):
        SignalTypeMatchClassifier.get_with_default_settings()


def test_classify_photo(store: FakeBankStore, tmp_path: pathlib.Path) -> None:
    photo = tmp_path / "photo.png"
    pixels = random.Random(0).randbytes(16 * 16 * 3)
    Image.frombytes("RGB", (16, 16), pixels).resize((256, 256)).save(photo)
    pdq = PdqSignal.hash_from_file(photo)
    assert pdq
    a = store.add("A", {PdqSignal: pdq})
    result = matcher(store).classify(PhotoContent.fromPath(photo))
    assert ids(result) == {"A": [a]}
    assert str(result) == "A(pdq:0)"


def test_classify_photo_without_hash(
    store: FakeBankStore, tmp_path: pathlib.Path
) -> None:
    # A blank photo is below the PDQ quality threshold
    photo = tmp_path / "blank.png"
    Image.new("RGB", (256, 256)).save(photo)
    assert PdqSignal.hash_from_file(photo) == ""
    store.add("A", {PdqSignal: "0" * 64})
    assert matcher(store).classify(PhotoContent.fromPath(photo)).labels == {}


def test_classify_video(store: FakeBankStore, tmp_path: pathlib.Path) -> None:
    video = tmp_path / "video.mp4"
    video.write_bytes(b"not really a video")
    md5 = VideoMD5Signal.hash_from_file(video)
    sha256 = VideoSHA256Signal.hash_from_file(video)
    a = store.add("A", {VideoMD5Signal: md5})
    b = store.add("B", {VideoMD5Signal: md5, VideoSHA256Signal: sha256})
    result = matcher(store).classify(VideoContent.fromPath(video))
    assert ids(result) == {"A": [a], "B": [b, b]}

    # Only signal types in the config store are used
    result = matcher(store, signal_types=[VideoSHA256Signal]).classify(
        VideoContent.fromPath(video)
    )
    assert ids(result) == {"B": [b]}


def test_classify_text(store: FakeBankStore) -> None:
    class TextMD5Signal(UrlMD5Signal):
        """A TextHasher for text: the built-in one is only for URLs"""

        @classmethod
        def get_content_types(cls) -> t.List[t.Type[ContentType]]:
            return [TextContent]

    text = "hello there, friend"
    a = store.add("A", {RawTextSignal: text})
    b = store.add("B", {TextMD5Signal: TextMD5Signal.hash_from_str(text)})
    m = matcher(store, signal_types=[RawTextSignal, TextMD5Signal])
    assert ids(m.classify(TextContent.fromStr(text))) == {"A": [a], "B": [b]}


def test_classify_url(store: FakeBankStore) -> None:
    url = "https://example.invalid/a"
    a = store.add("A", {URLSignal: url})
    b = store.add("B", {UrlMD5Signal: UrlMD5Signal.hash_from_str(url)})
    m = matcher(store)
    assert ids(m.classify(URLContent.fromStr(url))) == {"A": [a], "B": [b]}
    # Both ignore the scheme, but only the URL signal ignores www.
    http = URLContent.fromStr("http://example.invalid/a")
    assert ids(m.classify(http)) == {"A": [a], "B": [b]}
    www = URLContent.fromStr("www.example.invalid/a")
    assert ids(m.classify(www)) == {"A": [a]}


def test_classify_signals_same_as_their_content(
    store: FakeBankStore, tmp_path: pathlib.Path
) -> None:
    store.add_bank("HALF", 0.5)
    contents: t.List[t.Tuple[ContentType, t.List[t.Type[SignalType]]]] = []
    for i in range(20):
        video = tmp_path / f"{i}.mp4"
        video.write_text(str(i))
        contents += [
            (VideoContent.fromPath(video), [VideoMD5Signal, VideoSHA256Signal]),
            (URLContent.fromStr(f"https://example.invalid/{i}"), [UrlMD5Signal]),
        ]
    pairs = []
    for content, signal_types in contents:
        signals = {s: get_signal(s, content) for s in signal_types}
        store.add("A", signals)
        store.add("HALF", signals)
        instances = [s.fromStr(signal) for s, signal in signals.items()]
        pairs.append((content, SignalsContent(instances)))

    m = matcher(store, ratios={VideoMD5Signal: 0.5})
    results = [m.classify(from_signals) for _, from_signals in pairs]
    assert [summary(r) for r in results] == [
        summary(m.classify(content)) for content, _ in pairs
    ]
    assert all("A" in r.labels for r in results)
    # The bank coin flip has the same seed
    assert {"HALF" in r.labels for r in results} == {True, False}


def test_classify_signals_same_as_match_signals(store: FakeBankStore) -> None:
    store.add_bank("HALF", 0.5)
    md5s = [f"{i:032x}" for i in range(20)]
    for md5 in md5s:
        store.add("HALF", {VideoMD5Signal: md5})
    m = matcher(store)
    results = []
    for md5 in md5s:
        signal = VideoMD5Signal.fromStr(md5)
        # SHA256 has no index, so it doesn't affect the draw
        content = SignalsContent([signal, VideoSHA256Signal.fromStr(SHA256)])
        results.append(m.classify(content))
        assert summary(results[-1]) == summary(m.match_signals([signal]))
    assert {r.has_match for r in results} == {True, False}


def test_classify_signals_filters(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    b = store.add("B", {VideoSHA256Signal: SHA256})
    content = SignalsContent(
        [VideoMD5Signal.fromStr(MD5), VideoSHA256Signal.fromStr(SHA256)]
    )
    # Disabled signal types are skipped. The signals' content types don't matter
    m = matcher(store, content_types=[], ratios={VideoMD5Signal: 0.0})
    assert ids(m.classify(content)) == {"B": [b]}
    assert m.classify(SignalsContent([])).labels == {}
    # Ignore banks apply
    store.add("GLOBAL-IGNORE", {VideoMD5Signal: MD5})
    assert matcher(store).classify(content).labels == {}


def test_classify_content_type_without_backing(store: FakeBankStore) -> None:
    class BareContent(ContentType):
        pass

    class BareSignal(UrlMD5Signal):
        @classmethod
        def get_content_types(cls) -> t.List[t.Type[ContentType]]:
            return [BareContent]

    m = matcher(store, signal_types=[BareSignal], content_types=[BareContent])
    assert m.get_supported_content_types() == [SignalsContent]
    with pytest.raises(ValueError, match="Unsupported content type"):
        m.classify(BareContent())


def test_classify_extension_content_type(
    store: FakeBankStore, tmp_path: pathlib.Path
) -> None:
    class AudioContent(FileBackedContent):
        @classmethod
        def fromPath(cls, path: pathlib.Path) -> t.Self:
            return cls(path)

    class AudioSignal(SimpleSignalType, FileHasher):
        @classmethod
        def get_content_types(cls) -> t.List[t.Type[ContentType]]:
            return [AudioContent]

        @classmethod
        def get_index_cls(cls) -> t.Type[SignalTypeIndex]:
            return TrivialSignalTypeIndex

        @classmethod
        def validate_signal_str(cls, signal_str: str) -> str:
            return signal_str

        @classmethod
        def fromStr(cls, signal_str: str) -> t.Self:
            raise NotImplementedError

        @staticmethod
        def get_examples() -> t.List[str]:
            return []

        @classmethod
        def hash_from_file(cls, file: pathlib.Path) -> str:
            return f"audio {file.read_text()}"

    audio = tmp_path / "a.wav"
    audio.write_text("beep")
    a = store.add("A", {AudioSignal: "audio beep"})
    m = matcher(store, signal_types=[AudioSignal], content_types=[AudioContent])
    assert m.get_supported_content_types() == [AudioContent, SignalsContent]
    assert ids(m.classify(AudioContent.fromPath(audio))) == {"A": [a]}


def test_classify_skips_hashing_without_index(
    store: FakeBankStore, tmp_path: pathlib.Path
) -> None:
    video = tmp_path / "video.mp4"
    video.touch()
    content = VideoContent.fromPath(video)
    video.unlink()
    # With no index there is nothing to hash for, so the file isn't read
    assert matcher(store).classify(content).labels == {}


def test_classify_unsupported_content_type(
    store: FakeBankStore, tmp_path: pathlib.Path
) -> None:
    file = tmp_path / "file"
    file.touch()
    with pytest.raises(ValueError, match="Unsupported content type"):
        matcher(store).classify(FileContent.fromPath(file))
    with pytest.raises(ValueError, match="Unsupported content type"):
        matcher(store, disabled_content=[URLContent]).classify(
            URLContent.fromStr("https://example.com")
        )


def test_classify_is_repeatable(store: FakeBankStore, tmp_path: pathlib.Path) -> None:
    store.add_bank("HALF", 0.5)
    videos = []
    for i in range(20):
        path = tmp_path / f"{i}.mp4"
        path.write_text(str(i))
        store.add("HALF", {VideoMD5Signal: VideoMD5Signal.hash_from_file(path)})
        videos.append(VideoContent.fromPath(path))
    m = matcher(store)
    runs = [[m.classify(v).has_match for v in videos] for _ in range(3)]
    assert runs[0] == runs[1] == runs[2]
    assert set(runs[0]) == {True, False}


def test_classify_applies_ignore_banks(
    store: FakeBankStore, tmp_path: pathlib.Path
) -> None:
    video = tmp_path / "video.mp4"
    video.write_bytes(b"not really a video")
    md5 = VideoMD5Signal.hash_from_file(video)
    store.add("A", {VideoMD5Signal: md5})
    store.add("A-IGNORE", {VideoSHA256Signal: VideoSHA256Signal.hash_from_file(video)})
    b = store.add("B", {VideoMD5Signal: md5})
    m = matcher(store)
    assert ids(m.classify(VideoContent.fromPath(video))) == {"B": [b]}


def test_disabled_signal_type(
    store: FakeBankStore, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    video = tmp_path / "video.mp4"
    video.write_bytes(b"not really a video")
    md5 = VideoMD5Signal.hash_from_file(video)
    sha256 = VideoSHA256Signal.hash_from_file(video)
    store.add("A", {VideoMD5Signal: md5})
    b = store.add("B", {VideoSHA256Signal: sha256})

    def unexpected_hash(file: pathlib.Path) -> str:
        pytest.fail("Hashed with a disabled signal type")

    monkeypatch.setattr(VideoMD5Signal, "hash_from_file", unexpected_hash)
    m = matcher(store, ratios={VideoMD5Signal: 0.0})
    signals = [VideoMD5Signal.fromStr(md5), VideoSHA256Signal.fromStr(sha256)]
    assert ids(m.classify(VideoContent.fromPath(video))) == {"B": [b]}
    assert ids(m.match_signals(signals)) == {"B": [b]}
    # The explicit seed is only for the bank coin flip
    assert ids(m.match_signals(signals, seed=0)) == {"B": [b]}

    m = matcher(store, ratios={VideoMD5Signal: 0.0, VideoSHA256Signal: 0.0})
    assert VideoContent not in m.get_supported_content_types()
    assert m.match_signals(signals).labels == {}


def test_signal_type_not_in_config_store(store: FakeBankStore) -> None:
    store.add("A", {VideoMD5Signal: MD5})
    m = matcher(store, signal_types=[PdqSignal])
    assert m.match_signals([VideoMD5Signal.fromStr(MD5)]).labels == {}


def test_signal_type_ratio(store: FakeBankStore, tmp_path: pathlib.Path) -> None:
    store.add_bank("HALF", 0.5)
    md5_config = SignalTypeConfig(0.5, VideoMD5Signal)
    contents = []
    for i in range(40):
        path = tmp_path / f"{i}.mp4"
        path.write_text(str(i))
        md5 = VideoMD5Signal.hash_from_file(path)
        sha256 = VideoSHA256Signal.hash_from_file(path)
        store.add("A", {VideoMD5Signal: md5})
        store.add("B", {VideoSHA256Signal: sha256})
        store.add("HALF", {VideoSHA256Signal: sha256})
        contents.append((VideoContent.fromPath(path), md5, sha256))
    m = matcher(store, ratios={VideoMD5Signal: 0.5})

    used = set()
    for content, md5, sha256 in contents:
        signals = [VideoMD5Signal.fromStr(md5), VideoSHA256Signal.fromStr(sha256)]
        result = m.classify(content)
        assert ids(result) == ids(m.classify(content)) == ids(m.match_signals(signals))
        assert ("A" in result.labels) == md5_config.enabled_for_signal(md5)
        assert "B" in result.labels
        used.add("A" in result.labels)
        if "A" not in result.labels:
            # A signal that isn't used doesn't change the bank coin flip
            assert ids(result) == ids(m.match_signals(signals[1:]))
    assert used == {True, False}


def test_signal_type_and_bank_draws_are_independent(store: FakeBankStore) -> None:
    store.add_bank("HALF", 0.5)
    md5s = [f"{i:032x}" for i in range(400)]
    for md5 in md5s:
        store.add("HALF", {VideoMD5Signal: md5})
    m = matcher(store, ratios={VideoMD5Signal: 0.5})
    matched = sum(m.match_signals([VideoMD5Signal.fromStr(s)]).has_match for s in md5s)
    # A quarter of them. It would be half if both flips had the same draw.
    assert 60 < matched < 140
