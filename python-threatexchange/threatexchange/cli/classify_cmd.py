#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Classify command for labeling content with the enabled classifiers.
"""

import argparse
import logging
import typing as t

import requests

from threatexchange.classifier.classifier import ClassificationResult, Classifier
from threatexchange.classifier.signal_type_match import SignalTypeMatchClassifier
from threatexchange.cli import command_base
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.content_input import TParsedInput, resolve_inputs
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.helpers import restore_dashdash
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.signals import SignalsContent


class ClassifyCommand(command_base.Command):
    """
    Label content with classifiers

    Runs every enabled classifier that supports the content, and prints the
    labels that apply. signal_type_match is on by default: its labels are
    the banks the content matches, which include each fetched collaboration.
    Some classifiers send the content to an external service, and most are off
    by default. To see and enable them:
    ```
    $ threatexchange config classifier list
    $ threatexchange config classifier edit dummy_text --enable
    ```

    # Input
    The arguments are an optional content type, followed by the inputs.
    Options go before them. A file named like a type can be given as ./photo.
    ```
    # Files, with their content types inferred
    $ threatexchange classify my_photo.jpg post.txt

    # Files, with an explicit content type
    $ threatexchange classify photo my_photo.jpg other.png

    # Inline text
    $ threatexchange classify -- This is my cool text

    # As stdin
    $ echo This is my cool text | threatexchange classify

    # Only one of the enabled classifiers
    $ threatexchange classify --classifier dummy_text -- This is my cool text
    ```

    URLs are downloaded and their contents classified, except with the url
    content type, where each input is the URL to classify.

    Signal values and match history ids aren't content, so they can't be
    classified: use `threatexchange match`. Text that looks like the output of
    the hash command is read as signal values, unless you give its content
    type, as in `threatexchange classify text -- pdq is an algorithm`.

    # Output
    Each input, as it was given, followed by a line for each classifier:

    <input>
      <classifier>  <label>(<weight>) <label>(<weight>) ...

    The weight's meaning depends on the classifier, and some have none.
    "None" means that no label applies. With --show-all, every label is on its
    own line, and those that apply are marked FLAGGED.

    The exit code doesn't depend on the labels, only on whether something
    failed. If a classifier fails, the rest still run. An input that can't be
    read, or isn't valid content of its type, stops everything.
    """

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        content_types = sorted(settings.content_types.get_content_type_configs())
        ap.add_argument(
            "--classifier",
            "-c",
            dest="classifier_names",
            metavar="NAME",
            action="append",
            # Not argparse choices, because reading the names here would let
            # a bad classifier config break every other command
            help=(
                "limit to this classifier, which must not be disabled. It always"
                " runs, even with a fractional enabled ratio (can be repeated)"
            ),
        )
        ap.add_argument(
            "--show-all",
            "-a",
            action="store_true",
            help="show all labels, including those that don't apply",
        )
        ap.add_argument(
            "inputs",
            nargs=argparse.REMAINDER,
            metavar="[content_type] input",
            help=(
                f"optional content type ({', '.join(content_types)}),"
                " then files, URLs, - for stdin, or -- to interpret the remainder"
                " as text. With no inputs, reads stdin."
            ),
        )

    def __init__(
        self,
        inputs: t.List[str],
        classifier_names: t.Optional[t.List[str]] = None,
        show_all: bool = False,
    ) -> None:
        self.inputs = restore_dashdash(inputs)
        self.classifier_names = classifier_names
        self.show_all = show_all

    def execute(self, settings: CLISettings) -> None:
        classifier_types = self._get_classifier_types(settings)
        inputs = self._resolve_inputs(settings)

        failed = False
        classifiers: t.Dict[str, t.Tuple[Classifier, t.List[t.Type[ContentType]]]] = {}
        for name, classifier_type in sorted(classifier_types.items()):
            try:
                classifier = settings.make_classifier(classifier_type)
                supported = classifier.get_supported_content_types()
            except Exception as e:
                failed = True
                self._print_error(name, e)
            else:
                classifiers[name] = (classifier, supported)

        if failed and not classifiers:
            raise CommandError("No classifier could be created: see errors above")
        if any(
            isinstance(c, SignalTypeMatchClassifier) for c, _ in classifiers.values()
        ):
            self._fetch_if_unindexed(settings)

        for content, source in inputs:
            applicable = {
                name: classifier
                for name, (classifier, supported) in classifiers.items()
                # ContentType itself means any
                if type(content) in supported or ContentType in supported
            }
            if not applicable:
                self._print_none_applicable(source.name, type(content))
                continue

            print(source.name)
            width = max(len(name) for name in applicable)
            for name, classifier in applicable.items():
                try:
                    result = classifier.classify(content)
                except Exception as e:
                    failed = True
                    self._print_error(name, e)
                else:
                    self._print_result(name.ljust(width), result)

        if failed:
            raise CommandError("Not everything could be classified: see errors above")

    def _get_classifier_types(
        self, settings: CLISettings
    ) -> t.Mapping[str, t.Type[Classifier]]:
        """
        The classifiers that were asked for, or else the enabled ones.

        A fractional enabled ratio only decides whether a classifier runs when
        it wasn't asked for by name.
        """
        try:
            configs = settings.classifiers.get_classifier_type_configs()
            if self.classifier_names is None:
                return settings.classifiers.get_enabled_classifier_types()
        except ValueError as e:
            raise CommandError.user(str(e)) from e

        for name in self.classifier_names:
            if name not in configs:
                raise CommandError.user(
                    f"No such classifier {name!r}. "
                    f"Installed classifiers: {', '.join(sorted(configs))}"
                )
            if configs[name].enabled_ratio == 0.0:
                raise CommandError.user(
                    f"The {name} classifier is disabled. Enable it with "
                    f"`threatexchange config classifier edit {name} --enable`"
                )
        return {name: configs[name].classifier_type for name in self.classifier_names}

    def _resolve_inputs(self, settings: CLISettings) -> t.List[TParsedInput]:
        """Return the inputs, all of which are content."""
        try:
            ret = resolve_inputs(
                settings,
                self.inputs,
                only_signal=None,
                as_hashes=False,
                verb="classify",
            )
        except requests.RequestException as e:
            raise CommandError.external_dependency(f"Download failed: {e}") from e

        for content, source in ret:
            if source.kind == "history":
                raise CommandError.user(
                    f"{source.name} is a match history id, which can't be classified. "
                    f"Use `threatexchange match {source.name}`"
                )
            if isinstance(content, SignalsContent):
                raise CommandError.user(
                    f"{source.name} was read as signal values, which can't be "
                    "classified. Use `threatexchange match` for those, or give the "
                    "content type first, as in `threatexchange classify text -- <text>`"
                )
        return ret

    def _fetch_if_unindexed(self, settings: CLISettings) -> None:
        """
        If there are no indices to match against, act like `match` does.

        In demo mode that means fetching the sample data. With a configured
        collaboration, say to fetch, but still run the other classifiers.
        """
        if not settings.indices.is_empty():
            return
        if settings.has_configured_exchanges():
            self.stderr(
                f"{SignalTypeMatchClassifier.get_name()}: no indices to match "
                "against. Do you need to fetch?"
            )
            return
        self.stderr("You haven't built any indices, so we'll call `fetch` for you!")
        FetchCommand().execute(settings)

    def _print_none_applicable(
        self, input_name: str, content_type: t.Type[ContentType]
    ) -> None:
        self.stderr(
            f"{input_name}: no classifier to run on {content_type.get_name()} content. "
            "See `threatexchange config classifier list`, and enable one with "
            "`threatexchange config classifier edit NAME --enable`"
        )

    def _print_error(self, name: str, error: Exception) -> None:
        """Print an error that doesn't stop the command. Call from an except block."""
        logging.exception("%s failed", name)
        self.stderr(f"{name}: error: {str(error) or type(error).__name__}")

    def _print_result(self, name: str, result: ClassificationResult) -> None:
        labels = result.labels if self.show_all else result.positive_labels
        items = [(label, i.weight_str(), i.is_match) for label, i in labels.items()]
        items.sort()
        if not items:
            print(f"  {name}  None")
        elif not self.show_all:
            strs = (f"{label}({w})" if w else label for label, w, _ in items)
            print(f"  {name}  {' '.join(strs)}")
        else:
            print(f"  {name.rstrip()}")
            label_width = max(len(label) for label, _, _ in items)
            weight_width = max(len(weight) for _, weight, _ in items)
            for label, weight, is_match in items:
                flag = "FLAGGED" if is_match else ""
                line = f"{label:<{label_width}}  {weight:>{weight_width}}  {flag}"
                print(f"    {line.rstrip()}")
