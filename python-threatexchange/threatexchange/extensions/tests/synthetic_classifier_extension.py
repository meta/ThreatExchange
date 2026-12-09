# Copyright (c) Meta Platforms, Inc. and affiliates.

from threatexchange.classifier.classifier import (
    ClassificationInfo,
    ClassificationResult,
    Classifier,
)
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.text import TextContent
from threatexchange.extensions.manifest import ThreatExchangeExtensionManifest


class SyntheticClassifier(Classifier):
    def __init__(self) -> None:
        raise AssertionError("Loading the manifest must not construct its classifier")

    @classmethod
    def get_content_types(cls) -> list[type[ContentType]]:
        return [TextContent]

    def classify(
        self, content_type: type[ContentType], content_val: str
    ) -> ClassificationResult[ClassificationInfo]:
        raise AssertionError("Loading the manifest must not run inference")


TX_MANIFEST = ThreatExchangeExtensionManifest(classifiers=(SyntheticClassifier,))
