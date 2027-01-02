# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
JSON-backed enablement config for the core plugin types: signal types,
content types and classifiers.
"""

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from tempfile import NamedTemporaryFile
import typing as t

from threatexchange.classifier.classifier import Classifier
from threatexchange.content_type.content_base import ContentType
from threatexchange.signal_type.signal_base import SignalType2
from threatexchange.storage.interfaces import (
    ClassifierTypeConfig,
    ContentTypeConfig,
    IClassifierTypeConfigStore,
    IContentTypeConfigStore,
    ISignalTypeConfigStore,
    SignalTypeConfig,
)

_SIGNAL_TYPES = "signal_types"
_CONTENT_TYPES = "content_types"
_CLASSIFIERS = "classifiers"


class CoreIfaceConfigs(
    ISignalTypeConfigStore, IContentTypeConfigStore, IClassifierTypeConfigStore
):
    """
    Store per-type overrides for signal types, content types and classifiers.

    Everything lives in one JSON file:

        {
          "classifiers": {name: enabled_ratio},
          "content_types": {name: enabled},
          "signal_types": {name: enabled_ratio}
        }

    Only currently installed types are returned, but overrides are retained
    when an extension is removed. Unconfigured signal and content types are
    on by default. Unconfigured classifiers use their
    `Classifier.get_default_enabled_ratio()`, which is off unless the
    classifier overrides it. Unknown top-level keys are left untouched on
    write, and a write only replaces the section it changes.

    Use one writer at a time: concurrent updates can overwrite one another.
    """

    def __init__(
        self,
        path: Path,
        *,
        signal_types: Iterable[type[SignalType2]] = (),
        content_types: Iterable[type[ContentType]] = (),
        classifier_types: Iterable[type[Classifier]] = (),
    ) -> None:
        self._path = path
        self._signal_types = {st.get_name(): st for st in signal_types}
        self._content_types = {ct.get_name(): ct for ct in content_types}
        self._classifier_types = tuple(classifier_types)

    # Reading and writing

    def _read(self) -> dict[str, t.Any]:
        """Read the whole file. A missing file is empty."""
        try:
            with self._path.open(encoding="utf-8") as file:
                data: object = json.load(file)
        except FileNotFoundError:
            return {}
        except ValueError as exc:
            raise ValueError(f"Invalid JSON in {self._path.name}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Expected a JSON object in {self._path.name}")
        return data

    def _section(self, data: Mapping[str, t.Any], key: str) -> dict[str, t.Any]:
        """
        Validate and return one section.

        Sections are checked separately so a bad classifier entry does not
        break hashing and matching, which only read signal and content types.
        """
        section = data.get(key, {})
        if not isinstance(section, dict):
            raise ValueError(f"Expected a JSON object for {key!r} in {self._path.name}")
        for name, value in section.items():
            if key == _CONTENT_TYPES:
                if not isinstance(value, bool):
                    raise ValueError(
                        f"Invalid enabled value for {name!r} in {self._path.name}"
                    )
            elif not _is_valid_ratio(value):
                raise ValueError(
                    f"Invalid enabled ratio for {name!r} in {self._path.name}"
                )
        return section

    def _set_override(self, key: str, name: str, value: float | bool) -> None:
        data = self._read()
        data[key] = {**self._section(data, key), name: value}

        # Close before replacing so the atomic write also works on Windows.
        file = NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self._path.parent, delete=False
        )
        tmp = Path(file.name)
        try:
            with file:
                json.dump(data, file, indent=2, sort_keys=True, allow_nan=False)
                file.write("\n")
            tmp.replace(self._path)
        finally:
            tmp.unlink(missing_ok=True)

    # ISignalTypeConfigStore

    def get_signal_type_configs(self) -> Mapping[str, SignalTypeConfig]:
        ratios = self._section(self._read(), _SIGNAL_TYPES)
        return {
            name: SignalTypeConfig(float(ratios.get(name, 1.0)), signal_type)
            for name, signal_type in self._signal_types.items()
        }

    def _create_or_update_signal_type_override(
        self, signal_type: str, enabled_ratio: float
    ) -> None:
        self._set_override(_SIGNAL_TYPES, signal_type, float(enabled_ratio))

    # IContentTypeConfigStore

    def get_content_type_configs(self) -> Mapping[str, ContentTypeConfig]:
        enabled = self._section(self._read(), _CONTENT_TYPES)
        return {
            name: ContentTypeConfig(enabled.get(name, True), content_type)
            for name, content_type in self._content_types.items()
        }

    def set_content_type_enabled(self, name: str, enabled: bool) -> None:
        # Nothing reads ContentTypeConfig.enabled yet: hashing and matching
        # use every installed content type. Add this together with that
        # filtering, so a disabled content type actually does something.
        raise NotImplementedError("Disabling content types is not supported yet")

    # IClassifierTypeConfigStore

    def _classifier_types_by_name(self) -> dict[str, type[Classifier]]:
        # Checked lazily so a name clash only breaks classifier commands.
        types: dict[str, type[Classifier]] = {}
        for classifier_type in self._classifier_types:
            name = classifier_type.get_name()
            if name in types:
                raise ValueError(f"Duplicate classifier name: {name!r}")
            types[name] = classifier_type
        return types

    def get_classifier_type_configs(self) -> Mapping[str, ClassifierTypeConfig]:
        types = self._classifier_types_by_name()
        ratios = self._section(self._read(), _CLASSIFIERS)
        return {
            name: ClassifierTypeConfig(
                float(ratios.get(name, classifier_type.get_default_enabled_ratio())),
                classifier_type,
            )
            for name, classifier_type in types.items()
        }

    def get_configured_classifier_names(self) -> set[str]:
        """Names of installed classifiers whose ratio is stored, not defaulted."""
        types = self._classifier_types_by_name()
        return set(self._section(self._read(), _CLASSIFIERS)) & set(types)

    def set_classifier_enabled_ratio(self, name: str, enabled_ratio: float) -> None:
        """Persist the ratio of a uniquely named, installed classifier."""
        classifier_type = self._classifier_types_by_name().get(name)
        if classifier_type is None:
            raise ValueError(f"Unknown classifier name: {name!r}")
        config = ClassifierTypeConfig(enabled_ratio, classifier_type)
        self._set_override(_CLASSIFIERS, name, float(config.enabled_ratio))


def _is_valid_ratio(ratio: object) -> bool:
    return (
        isinstance(ratio, (int, float))
        and not isinstance(ratio, bool)
        and 0.0 <= ratio <= 1.0
    )
