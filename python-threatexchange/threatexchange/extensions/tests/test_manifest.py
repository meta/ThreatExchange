# Copyright (c) Meta Platforms, Inc. and affiliates.

from threatexchange.cli.tests.fake_extension import (
    FakeContent,
    FakeSignal,
    FakeSignalExchange,
)
from threatexchange.extensions.manifest import ThreatExchangeExtensionManifest


def test_legacy_positional_manifest() -> None:
    manifest = ThreatExchangeExtensionManifest(
        (FakeSignal,), (FakeContent,), (FakeSignalExchange,)
    )

    assert manifest.signal_types == (FakeSignal,)
    assert manifest.content_types == (FakeContent,)
    assert manifest.apis == (FakeSignalExchange,)
    assert manifest.classifiers == ()


def test_load_legacy_keyword_manifest() -> None:
    manifest = ThreatExchangeExtensionManifest.load_from_module_name(
        "threatexchange.cli.tests.fake_extension"
    )

    assert manifest == ThreatExchangeExtensionManifest(
        (FakeSignal,), (FakeContent,), (FakeSignalExchange,)
    )


def test_load_classifier_declaration() -> None:
    manifest = ThreatExchangeExtensionManifest.load_from_module_name(
        "threatexchange.extensions.tests.synthetic_classifier_extension"
    )
    from threatexchange.extensions.tests.synthetic_classifier_extension import (
        SyntheticClassifier,
    )

    assert manifest.classifiers == (SyntheticClassifier,)
