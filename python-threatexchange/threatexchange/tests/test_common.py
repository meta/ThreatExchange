# Copyright (c) Meta Platforms, Inc. and affiliates.

import threatexchange.common


def test_camel_case_to_underscore():
    assert threatexchange.common.camel_case_to_underscore("AbcXyz") == "abc_xyz"


def test_normalize_string_collapses_repeated_characters():
    assert threatexchange.common.normalize_string("w0000000t") == "w00t"
    assert threatexchange.common.normalize_string("Sooooo goooood!!!") == "soogood"
    assert threatexchange.common.normalize_string("good") == "good"
    # repeats are only collapsed within a word
    assert threatexchange.common.normalize_string("too orderly") == "tooorderly"


def test_normalize_url_strips_only_a_leading_scheme():
    assert (
        threatexchange.common.normalize_url(
            "HTTPS://Example.com/r?to=https://a.example"
        )
        == b"example.com/r?to=https://a.example"
    )
    # without a scheme, a later "://" belongs to the url
    assert (
        threatexchange.common.normalize_url("example.com/r?to=https://a.example")
        == b"example.com/r?to=https://a.example"
    )
