# Copyright (c) Meta Platforms, Inc. and affiliates.
import unittest

from threatexchange.signal_type.signal_base import TrivialLinearSearchHashIndex

try:
    import tlsh

    _DISABLED = False
except ImportError:
    _DISABLED = True
else:
    from threatexchange.extensions.tlsh.text_tlsh import TextTLSHSignal

    class _TestTLSHIndex(TrivialLinearSearchHashIndex[str]):
        _SIGNAL_TYPE = TextTLSHSignal


_EXAMPLE_TEXT = (
    "A minimum string length must be 256 bytes! "
    "That's so much text this means it's not super "
    "useful for finding short text!"
)
_EXAMPLE_HASH = (
    "T1DFB092A1724AC2C0D3CA48452291EA04A5B75EB903A6E7577A54118FFA8148E98F9426"
)


@unittest.skipIf(_DISABLED, "tlsh not installed")
class TLSHHasherModuleUnitTest(unittest.TestCase):
    def test_tlsh_from_string(self):
        self.assertEqual(TextTLSHSignal.hash_from_str(_EXAMPLE_TEXT), _EXAMPLE_HASH)
        self.assertEqual(TextTLSHSignal.hash_from_str("too short"), "")

    def test_verified_hash_preserves_legacy_output(self):
        for text in (_EXAMPLE_HASH, _EXAMPLE_HASH + "\n", "T1" + "00" * 35):
            with self.subTest(text=text):
                signal = TextTLSHSignal.fromStr(text)
                self.assertIsInstance(signal, TextTLSHSignal)
                self.assertEqual(str(signal), text)
                self.assertEqual(str(TextTLSHSignal.fromStr(str(signal))), text)
                self.assertEqual(TextTLSHSignal.validate_signal_str(text), str(signal))

    def test_malformed_hashes_are_rejected(self):
        for text in (
            "",
            "TNULL",
            "T2" + _EXAMPLE_HASH[2:],
            _EXAMPLE_HASH[2:],
            _EXAMPLE_HASH[:-1],
            _EXAMPLE_HASH + "A",
            _EXAMPLE_HASH[:-1] + "G",
            "T1" + _EXAMPLE_HASH[2:].lower(),
            _EXAMPLE_HASH + " ",
            _EXAMPLE_HASH + "\r\n",
            _EXAMPLE_HASH + "\n\n",
        ):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "invalid TLSH hash"):
                    TextTLSHSignal(text)
                with self.assertRaisesRegex(ValueError, "invalid TLSH hash"):
                    TextTLSHSignal.fromStr(text)
                with self.assertRaisesRegex(ValueError, "invalid TLSH hash"):
                    TextTLSHSignal.validate_signal_str(text)

    def test_verified_hash_is_write_once(self):
        signal = TextTLSHSignal(_EXAMPLE_HASH)
        with self.assertRaises(AttributeError):
            signal._signal_str = "TNULL"
        with self.assertRaises(AttributeError):
            del signal._signal_str
        with self.assertRaises(AttributeError):
            signal.__init__(_EXAMPLE_HASH + "\n")
        self.assertEqual(str(signal), _EXAMPLE_HASH)

    def test_no_default_index(self):
        self.assertIsNone(TextTLSHSignal.get_index_cls())

    def test_prevalidated_query_matches_string_query(self):
        other_hash = TextTLSHSignal.hash_from_str(
            "At the garden market, the vendors displayed bright pumpkins, "
            "bags of apples, and baskets of fragrant rosemary beneath striped tents."
        )
        self.assertTrue(other_hash)
        self.assertNotEqual(other_hash, _EXAMPLE_HASH)
        index = _TestTLSHIndex.build(
            [
                (_EXAMPLE_HASH, "first"),
                (_EXAMPLE_HASH, "duplicate"),
                (other_hash, "other"),
            ]
        )
        for query in (_EXAMPLE_HASH, _EXAMPLE_HASH + "\n", other_hash):
            with self.subTest(query=query):
                signal = TextTLSHSignal.fromStr(query)
                self.assertEqual(index.query(str(signal)), index.query(query))
                expected = tlsh.diffxlen(_EXAMPLE_HASH, query)
                result = TextTLSHSignal.compare_hash(_EXAMPLE_HASH, query)
                self.assertEqual(result.distance.pretty_str(), str(expected))
                self.assertEqual(result.match, expected <= 30)
