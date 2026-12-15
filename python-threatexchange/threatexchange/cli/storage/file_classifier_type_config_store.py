# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from tempfile import NamedTemporaryFile

from threatexchange.classifier.classifier import Classifier
from threatexchange.storage.interfaces import (
    ClassifierTypeConfig,
    IClassifierTypeConfigStore,
)


class FileClassifierTypeConfigStore(IClassifierTypeConfigStore):
    """
    Store explicit ratios separately from other CLI settings.

    Only currently installed types are returned, but overrides are retained
    when an extension is removed. Unconfigured types are off by default.
    Use one writer at a time: concurrent updates can overwrite one another.
    """

    def __init__(
        self, path: Path, get_classifier_types: Callable[[], Iterable[type[Classifier]]]
    ) -> None:
        self._path = path
        self._get_classifier_types = get_classifier_types

    def _types_by_name(self) -> dict[str, type[Classifier]]:
        types: dict[str, type[Classifier]] = {}
        for classifier_type in self._get_classifier_types():
            name = classifier_type.get_name()
            if name in types:
                raise ValueError(f"Duplicate classifier name: {name!r}")
            types[name] = classifier_type
        return types

    def _read_ratios(self) -> dict[str, float]:
        try:
            with self._path.open(encoding="utf-8") as file:
                data: object = json.load(file)
        except FileNotFoundError:
            return {}
        except ValueError as exc:
            raise ValueError(f"Invalid JSON in {self._path.name}") from exc

        if not isinstance(data, dict):
            raise ValueError(
                f"Expected a map of classifier ratios in {self._path.name}"
            )
        ratios: dict[str, float] = {}
        for name, ratio in data.items():
            if (
                not isinstance(ratio, (int, float))
                or isinstance(ratio, bool)
                or not 0.0 <= ratio <= 1.0
            ):
                raise ValueError(
                    f"Invalid enabled ratio for {name!r} in {self._path.name}"
                )
            ratios[name] = float(ratio)
        return ratios

    def get_classifier_type_configs(self) -> Mapping[str, ClassifierTypeConfig]:
        types = self._types_by_name()
        ratios = self._read_ratios()
        return {
            name: ClassifierTypeConfig(ratios.get(name, 0.0), classifier_type)
            for name, classifier_type in types.items()
        }

    def set_enabled_ratio(self, name: str, enabled_ratio: float) -> None:
        """Persist the ratio of a uniquely named, installed classifier."""
        classifier_type = self._types_by_name().get(name)
        if classifier_type is None:
            raise ValueError(f"Unknown classifier name: {name!r}")
        config = ClassifierTypeConfig(enabled_ratio, classifier_type)
        ratios = self._read_ratios()
        ratios[name] = float(config.enabled_ratio)

        # Close before replacing so the atomic write also works on Windows.
        file = NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self._path.parent, delete=False
        )
        tmp = Path(file.name)
        try:
            with file:
                json.dump(ratios, file, indent=2, sort_keys=True, allow_nan=False)
                file.write("\n")
            tmp.replace(self._path)
        finally:
            tmp.unlink(missing_ok=True)
