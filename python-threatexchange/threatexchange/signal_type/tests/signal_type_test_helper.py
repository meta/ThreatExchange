# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Shared tests for SignalType implementations.

Subclass SignalTypeAutoTest, set TYPE, and override the get_*_cases() hooks
that apply to your type. See test_md5_hash.py in this directory for an example.

A test is skipped, not failed, when:
  * TYPE doesn't implement the interface it covers (e.g. compare_hash() tests
    on a type that isn't a FileHasher)
  * TYPE.fromStr() or compare_content() raises NotImplementedError
  * the hook it reads its cases from returns nothing
"""

import dataclasses
import io
import pathlib
import random
import re
import typing as t

import pytest

from threatexchange.content_type.content_base import ContentType, StrBackedContent
from threatexchange.content_type.file import FileContent
from threatexchange.signal_type.index import SignalSimilarityInfo
from threatexchange.signal_type.signal_base import (
    BytesHasher,
    DerivedFromContent,
    FileHasher,
    MatchesStr,
    SignalComparisonResult,
    SignalType,
    TextHasher,
)

# A signal string, alone (expected to be returned unchanged by
# validate_signal_str()), or paired with what validate_signal_str() should
# return, or with the Exception it should raise
THashValidateCase = t.Union[str, t.Tuple[str, t.Union[None, str, t.Type[Exception]]]]
# (hash1, hash2[, expect_match=True[, expected_distance]])
THashCompareCase = t.Union[
    t.Tuple[str, str], t.Tuple[str, str, bool], t.Tuple[str, str, bool, t.Any]
]
# (signal, haystack[, expect_match=True[, expected_distance]])
TMatchesStrCase = THashCompareCase

_C = t.TypeVar("_C")


@dataclasses.dataclass
class _IndexValue:
    """An index value that is neither hashable nor orderable"""

    name: str
    number: int
    tags: t.List[str]


# Each makes a distinct value from the position of a signal
_INDEX_VALUE_FACTORIES: t.Dict[str, t.Callable[[int], t.Any]] = {
    # Offset, so that an index returning its own internal ids fails
    "int": lambda i: 1_000_000 + i,
    "dataclass": lambda i: _IndexValue(f"value {i}", i, [f"tag {i}"]),
}


class SignalTypeHashTest:
    """
    Assertion helpers for SignalType tests.
    """

    TYPE: t.ClassVar[t.Type[SignalType]]

    def assert_signal_str_valid(
        self, s: str, expected: t.Optional[str] = None, *, valid: bool = True
    ):
        if not valid:
            self.assert_signal_str_invalid(s)
            return
        expected = s if expected is None else expected
        validated = self.TYPE.validate_signal_str(s)
        assert expected == validated
        # The normalized form should be stable
        assert self.TYPE.validate_signal_str(validated) == validated

    def assert_signal_str_invalid(
        self, s: str, expected_exception=Exception, *args, **kwargs
    ) -> None:
        with pytest.raises(expected_exception, *args, **kwargs):
            self.TYPE.validate_signal_str(s)


class SignalTypeAutoTest(SignalTypeHashTest):
    """
    Generates the tests that every SignalType should pass.

    Provide test data by overriding the get_*_cases() hooks.
    """

    # Number of signals to draw from get_random_signal() in tests
    RANDOM_SIGNAL_COUNT: t.ClassVar[int] = 8

    # ==== Hooks for test data ====

    def get_validate_hash_cases(self) -> t.Iterable[THashValidateCase]:
        """Inputs to validate_signal_str(), and fromStr() if implemented"""
        return ()

    def get_compare_hash_cases(self) -> t.Iterable[THashCompareCase]:
        """FileHasher only: inputs to compare_hash(), and compare_signal()"""
        return ()

    def get_matches_str_cases(self) -> t.Iterable[TMatchesStrCase]:
        """
        MatchesStr only: inputs to matches_str().

        Also checks compare_content(), and compare_signal() for DerivedFromContent.
        """
        return ()

    def get_hashes_from_str_cases(self) -> t.Iterable[t.Tuple[str, str]]:
        """TextHasher only: (text, expected hash_from_str())"""
        return ()

    def get_hash_from_file_cases(self) -> t.Iterable[t.Tuple[pathlib.Path, str]]:
        """
        FileHasher only: (path, expected hash).

        Also checks hash_from_bytes() for BytesHasher and hash_from_str() for
        TextHasher on the file's contents, and compare_content() on the file.
        """
        return ()

    # ==== Helpers ====

    @staticmethod
    def _cases(cases: t.Iterable[_C], hook: str) -> t.List[_C]:
        ret = list(cases)
        if not ret:
            pytest.skip(f"no test cases, override {hook}() to add some")
        return ret

    def _require(self, interface: type) -> None:
        if not issubclass(self.TYPE, interface):
            pytest.skip(f"{self.TYPE.__name__} is not a {interface.__name__}")

    def _from_str(self, signal_str: str) -> SignalType:
        try:
            return self.TYPE.fromStr(signal_str)
        except NotImplementedError:
            pytest.skip(f"{self.TYPE.__name__}.fromStr() is not implemented")

    def _is_signal(self, s: str) -> bool:
        """matches_str() can accept strings that aren't signals, like blank text"""
        try:
            self._from_str(s)
        except ValueError:
            return False
        return True

    def _random_signals(self, seed: int = 0) -> t.List[str]:
        rng = random.Random(seed)
        return [
            self.TYPE.get_random_signal(rng) for _ in range(self.RANDOM_SIGNAL_COUNT)
        ]

    def _sample_signals(self) -> t.List[str]:
        """Known-valid, normalized signals: the examples and some random ones"""
        return list(dict.fromkeys(self.TYPE.get_examples() + self._random_signals()))

    @staticmethod
    def _assert_comparison(
        result: SignalComparisonResult, case: t.Sequence[t.Any]
    ) -> None:
        expect_match = case[2] if len(case) > 2 else True
        assert result.match == expect_match, f"Case: {case}"
        if len(case) > 3:
            expected = case[3]
            actual: t.Any = result.distance
            # Bare values compare against single-distance similarity info
            if not isinstance(expected, SignalSimilarityInfo):
                actual = getattr(actual, "distance", actual)
            assert actual == expected, f"Case: {case}"

    def _overrides_get_random_signal(self) -> bool:
        return (
            self.TYPE.get_random_signal.__func__  # type: ignore[attr-defined]
            is not SignalType.get_random_signal.__func__  # type: ignore[attr-defined]
        )

    # ==== Tests for every SignalType ====

    def test_get_name(self):
        name = self.TYPE.get_name()
        assert re.fullmatch(r"[a-z][a-z0-9_]*", name), f"bad name: {name!r}"

    def test_content_types(self):
        content_types = self.TYPE.get_content_types()
        assert content_types, f"{self.TYPE.__name__} has no content types"
        for content_type in content_types:
            assert issubclass(content_type, ContentType), content_type

    def test_examples(self):
        examples = self.TYPE.get_examples()
        # It's possible that there some SignalTypes where this doesn't make
        # sense, in which case you can override this test to just always pass
        assert examples, f"Add some examples to {self.TYPE.__name__}.get_examples()"
        for example in examples:
            # Examples should already be in their normalized form
            self.assert_signal_str_valid(example)
            if issubclass(self.TYPE, FileHasher):
                assert self.TYPE.compare_hash(
                    example, example
                ).match, f"Case: {example}"

    def test_validate_hash(self):
        for case in self._cases(
            self.get_validate_hash_cases(), "get_validate_hash_cases"
        ):
            s, expected = (case, None) if isinstance(case, str) else case
            if isinstance(expected, type):  # Exception
                self.assert_signal_str_invalid(s, expected)
            else:
                self.assert_signal_str_valid(s, expected)

    def test_random_signal_with_rng(self):
        global_state = random.getstate()
        signals = self._random_signals(seed=0)
        # Passing an rng shouldn't touch the global random state
        assert random.getstate() == global_state
        # Same seed, same sequence
        assert signals == self._random_signals(seed=0)
        for signal in signals:
            self.assert_signal_str_valid(signal)
        if self._overrides_get_random_signal():
            assert len(set(signals)) > 1, "get_random_signal() isn't very random"
            assert signals != self._random_signals(seed=1)
        else:
            examples = self.TYPE.get_examples()
            assert all(s in examples for s in signals)

    def test_random_signal_default_rng(self):
        global_state = random.getstate()
        try:
            random.seed(0)
            omitted = [self.TYPE.get_random_signal() for _ in range(4)]
            random.seed(0)
            explicit_none = [self.TYPE.get_random_signal(None) for _ in range(4)]
            assert omitted == explicit_none
        finally:
            random.setstate(global_state)

    def test_from_str_round_trip(self):
        for s in self._sample_signals():
            signal = self._from_str(s)
            assert isinstance(signal, self.TYPE)
            # Normalized strings serialize back to themselves
            assert str(signal) == s
            reparsed = self.TYPE.fromStr(str(signal))
            assert str(reparsed) == s
            if type(signal).__eq__ is not object.__eq__:
                assert reparsed == signal

    def test_from_str_matches_validate(self):
        """fromStr() accepts and rejects the same strings as validate_signal_str()"""
        cases = self._cases(self.get_validate_hash_cases(), "get_validate_hash_cases")
        self._from_str(self.TYPE.get_examples()[0])  # skip if not implemented
        for case in cases:
            s, expected = (case, None) if isinstance(case, str) else case
            if isinstance(expected, type):  # Exception
                with pytest.raises(expected):
                    self.TYPE.fromStr(s)
            else:
                expected = s if expected is None else expected
                assert str(self.TYPE.fromStr(s)) == expected, f"Case: {case}"

    def test_index_serialize_round_trip(self):
        signals = self._sample_signals()
        index_cls = self.TYPE.get_index_cls()
        index = index_cls.build((s, i) for i, s in enumerate(signals))
        buffer = io.BytesIO()
        index.serialize(buffer)
        buffer.seek(0)
        restored = index_cls.deserialize(buffer)

        def results(idx, query: str) -> t.List[t.Tuple[t.Any, str]]:
            return sorted(
                (m.metadata, m.similarity_info.pretty_str()) for m in idx.query(query)
            )

        for s in signals:
            assert results(restored, s) == results(index, s), f"Query: {s}"

    def test_index_matches_reference(self):
        """
        The index returns the same matches as compare_hash() or matches_str().

        Signals and queries come from the examples, random signals, and the
        compare_hash() or matches_str() cases.
        """
        compare: t.Callable[[str, str], bool]
        if issubclass(self.TYPE, FileHasher):
            cases = list(self.get_compare_hash_cases())
            file_hasher = self.TYPE
            compare = lambda signal, query: file_hasher.compare_hash(
                signal, query
            ).match
        elif issubclass(self.TYPE, MatchesStr):
            cases = list(self.get_matches_str_cases())
            str_matcher = self.TYPE
            compare = lambda signal, haystack: str_matcher.matches_str(
                signal, haystack
            ).match
        else:
            pytest.skip(f"{self.TYPE.__name__} is not a FileHasher or MatchesStr")

        samples = self._sample_signals()
        signals = list(dict.fromkeys(samples + [c[0] for c in cases]))
        queries = list(dict.fromkeys(samples + [c[1] for c in cases]))
        index = self.TYPE.get_index_cls().build((s, i) for i, s in enumerate(signals))
        for query in queries:
            expected = {i for i, s in enumerate(signals) if compare(s, query)}
            actual = {m.metadata for m in index.query(query)}
            assert actual == expected, f"Query: {query!r}"

    @pytest.mark.parametrize("value_type", _INDEX_VALUE_FACTORIES)
    def test_index_value_types(self, value_type: str):
        """
        The index stores any type of value, and querying a signal returns its value.

        Other values can be returned too, since other signals may be similar.
        """
        # (signal, query that matches it)
        pairs = [(s, s) for s in self._sample_signals()]
        if issubclass(self.TYPE, MatchesStr) and not issubclass(self.TYPE, FileHasher):
            # These signals may be patterns that don't match their own text
            pairs = [
                (case[0], case[1])
                for case in self._cases(
                    self.get_matches_str_cases(), "get_matches_str_cases"
                )
                if len(case) < 3 or case[2]
            ]
        make_value = _INDEX_VALUE_FACTORIES[value_type]
        index = self.TYPE.get_index_cls().build(
            (signal, make_value(i)) for i, (signal, _) in enumerate(pairs)
        )
        for i, (_, query) in enumerate(pairs):
            expected = make_value(i)
            actual = [m.metadata for m in index.query(query)]
            assert expected in actual, f"Query: {query!r}"
            assert all(type(v) is type(expected) for v in actual), f"Query: {query!r}"

    # ==== Tests for specific interfaces ====

    def test_compare_hash(self):
        self._require(FileHasher)
        assert issubclass(self.TYPE, FileHasher)  # For typing
        for case in self._cases(
            self.get_compare_hash_cases(), "get_compare_hash_cases"
        ):
            self._assert_comparison(self.TYPE.compare_hash(*case[:2]), case)

    def test_matches_str(self):
        self._require(MatchesStr)
        assert issubclass(self.TYPE, MatchesStr)  # For typing
        for case in self._cases(self.get_matches_str_cases(), "get_matches_str_cases"):
            self._assert_comparison(self.TYPE.matches_str(*case[:2]), case)

    def test_compare_signal(self):
        """compare_signal() agrees with compare_hash() or matches_str()"""
        self._require(DerivedFromContent)
        for s in self._sample_signals():
            assert self._from_str(s).compare_signal(self._from_str(s)).match, s
        if issubclass(self.TYPE, FileHasher):
            cases = self._cases(self.get_compare_hash_cases(), "get_compare_hash_cases")
        else:
            cases = self._cases(self.get_matches_str_cases(), "get_matches_str_cases")
            cases = [
                c for c in cases if self._is_signal(c[0]) and self._is_signal(c[1])
            ]
            assert cases, "no matches_str() case has two valid signals"
        for case in cases:
            banked, query = self._from_str(case[0]), self._from_str(case[1])
            self._assert_comparison(banked.compare_signal(query), case)

    def test_compare_content_str(self):
        """compare_content() agrees with matches_str()"""
        self._require(MatchesStr)
        content_types = [
            c for c in self.TYPE.get_content_types() if issubclass(c, StrBackedContent)
        ]
        cases = self._cases(self.get_matches_str_cases(), "get_matches_str_cases")
        cases = [c for c in cases if self._is_signal(c[0])]
        assert cases, "no matches_str() case has a valid signal"
        for case in cases:
            signal = self._from_str(case[0])
            for content_type in content_types:
                content = content_type.fromStr(case[1])
                try:
                    result = signal.compare_content(content)
                except NotImplementedError:
                    pytest.skip(
                        f"{self.TYPE.__name__}.compare_content() is not implemented"
                    )
                self._assert_comparison(result, case)

    def test_compare_content_file(self):
        """A file matches its own signal"""
        self._require(FileHasher)
        for path, expected in self._cases(
            self.get_hash_from_file_cases(), "get_hash_from_file_cases"
        ):
            content = FileContent.fromPath(path)
            assert self._from_str(expected).compare_content(content).match, path

    def test_hash_from_str(self):
        self._require(TextHasher)
        assert issubclass(self.TYPE, TextHasher)  # For typing
        hashed = self.TYPE.hash_from_str("test string")
        assert hashed, f"{self.TYPE.__name__} produced no output from hasher"
        self.assert_signal_str_valid(hashed)
        for s, expected in self.get_hashes_from_str_cases():
            assert self.TYPE.hash_from_str(s) == expected, f"Case: {(s, expected)}"

    def test_hash_from_file(self):
        self._require(FileHasher)
        assert issubclass(self.TYPE, FileHasher)  # For typing
        for path, expected in self._cases(
            self.get_hash_from_file_cases(), "get_hash_from_file_cases"
        ):
            self.assert_signal_str_valid(expected)
            assert self.TYPE.hash_from_file(path) == expected, f"File: {path}"
            if issubclass(self.TYPE, BytesHasher):
                assert self.TYPE.hash_from_bytes(path.read_bytes()) == expected
            if issubclass(self.TYPE, TextHasher):
                assert self.TYPE.hash_from_str(path.read_text()) == expected


class TextHasherAutoTest(SignalTypeAutoTest):
    """Deprecated: SignalTypeAutoTest now covers TextHasher"""


class MatchesStrAutoTest(SignalTypeAutoTest):
    """Deprecated: SignalTypeAutoTest now covers MatchesStr"""
