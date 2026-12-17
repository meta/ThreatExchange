# Copyright (c) Meta Platforms, Inc. and affiliates.

from collections.abc import Mapping
from unittest.mock import patch

import pytest

from threatexchange.classifier.classifier import (
    ClassificationInfo,
    ClassificationResult,
    Classifier,
)
from threatexchange.content_type.content_base import ContentType
from threatexchange.storage.interfaces import (
    ClassifierTypeConfig,
    IClassifierTypeConfigStore,
    IUnifiedStore,
)


class OffClassifier(Classifier):
    def __init__(self) -> None:
        raise AssertionError("Eligibility must not construct classifiers")

    @classmethod
    def get_content_types(cls) -> list[type[ContentType]]:
        return []

    def classify(
        self, content_type: type[ContentType], content_val: str
    ) -> ClassificationResult[ClassificationInfo]:
        raise AssertionError("Eligibility must not run classifiers")


class OnClassifier(OffClassifier):
    pass


class SampledClassifier(OffClassifier):
    pass


class AlsoSampledClassifier(OffClassifier):
    pass


class InMemoryClassifierTypeConfigStore(IClassifierTypeConfigStore):
    def __init__(self, configs: Mapping[str, ClassifierTypeConfig]) -> None:
        self._configs = configs

    def get_classifier_type_configs(self) -> Mapping[str, ClassifierTypeConfig]:
        return self._configs


@pytest.mark.parametrize(
    ("seed", "sampled_class"),
    [(0, SampledClassifier), (1, AlsoSampledClassifier)],
)
def test_enabled_classifier_types(seed: int, sampled_class: type[Classifier]) -> None:
    configs = {
        cls.get_name(): ClassifierTypeConfig(ratio, cls)
        for cls, ratio in (
            (OffClassifier, 0.0),
            (SampledClassifier, 0.5),
            (AlsoSampledClassifier, 0.5),
            (OnClassifier, 1.0),
        )
    }
    store = InMemoryClassifierTypeConfigStore(configs)
    reordered_store = InMemoryClassifierTypeConfigStore(dict(reversed(configs.items())))
    expected = {
        OnClassifier.get_name(): OnClassifier,
        sampled_class.get_name(): sampled_class,
    }

    assert store.get_enabled_classifier_types(seed) == expected
    assert reordered_store.get_enabled_classifier_types(seed) == expected
    assert store.get_enabled_classifier_types(seed) == expected


@pytest.mark.parametrize("pid", [1, 3])
def test_classifier_seed_defaults_to_current_process(pid: int) -> None:
    name = SampledClassifier.get_name()
    store = InMemoryClassifierTypeConfigStore(
        {name: ClassifierTypeConfig(0.5, SampledClassifier)}
    )
    with patch("threatexchange.storage.interfaces.getpid", return_value=pid):
        expected = store.get_enabled_classifier_types(seed=pid)
        assert store.get_enabled_classifier_types() == expected
        assert store.get_enabled_classifier_types(seed=None) == expected
        assert store.get_enabled_classifier_types() == expected
        assert store.get_enabled_classifier_types(seed=0) == {name: SampledClassifier}


@pytest.mark.parametrize(("ratio", "enabled"), [(0.1, False), (0.2, True)])
def test_intermediate_ratio_changes_eligibility(ratio: float, enabled: bool) -> None:
    name = SampledClassifier.get_name()
    store = InMemoryClassifierTypeConfigStore(
        {name: ClassifierTypeConfig(ratio, SampledClassifier)}
    )
    assert (name in store.get_enabled_classifier_types(seed=0)) is enabled


@pytest.mark.parametrize("ratio", [-0.01, 1.01, float("inf"), float("nan")])
def test_invalid_enabled_ratio(ratio: float) -> None:
    with pytest.raises(ValueError, match="enabled ratio"):
        ClassifierTypeConfig(ratio, OffClassifier)


def test_classifier_type_config_store_is_standalone() -> None:
    assert not issubclass(IUnifiedStore, IClassifierTypeConfigStore)
