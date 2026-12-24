#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Match command for parsing simple data sources against the dataset.
"""

from dataclasses import dataclass, field
import argparse
import logging
import pathlib
import typing as t
import tempfile


from threatexchange import common
from threatexchange.cli import command_base
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.content_input import (
    ContentInput,
    parse_hash_rows,
    resolve_inputs,
    signal_types_for_content,
    validate_signal,
)
from threatexchange.cli.helpers import restore_dashdash
from threatexchange.content_type.content_base import ContentType, RotationType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata
from threatexchange.signal_type.signal_base import (
    SignalType,
    MatchesStr,
    FileHasher,
)
from threatexchange.signal_type.index import (
    IndexMatch,
    SignalTypeIndex,
    IndexMatchUntyped,
    SignalSimilarityInfo,
    T,
)
from threatexchange.storage.interfaces import SignalQueryHistoryRecord

TMatcher = t.Callable[[pathlib.Path], t.List[IndexMatch]]
TGetIndex = t.Callable[[t.Type[SignalType]], t.Optional[SignalTypeIndex]]


@dataclass
class _IndexMatchWithRotation(t.Generic[T]):
    match: IndexMatchUntyped[SignalSimilarityInfo, T]
    rotation_type: t.Optional[RotationType] = field(default=None)

    def __str__(self):
        # Supposed to be without whitespace, but let's make sure
        distance_str = "".join(self.match.similarity_info.pretty_str().split())
        if self.rotation_type is None:
            return distance_str
        return f"{self.rotation_type.name} {distance_str}"


class MatchCommand(command_base.Command):
    """
    Match content to fetched signals

    Runs the given content through applicable SignalTypes, and compare it
    with previously fetched signals stored in the index files. Only
    SignalTypes supported by the CLI and your extensions can be matched,
    even if you can fetch them. Any matches will be printed to screen.

    # Input
    The arguments are an optional content type or signal type, followed by
    the inputs. A file named like a type can be given as ./photo.
    ```
    # A file, with its content type inferred from it
    $ threatexchange match my_photo.jpg

    # A file, with an explicit content type
    $ threatexchange match photo my_photo.jpg

    # Inline text
    $ threatexchange match -- This is my cool text

    # As stdin, which can also be the output of the hash command
    $ echo This is my cool text | threatexchange match text -
    $ threatexchange hash photo my_photo.jpg | threatexchange match

    # Signal values, by naming the signal type
    $ threatexchange match pdq <hash>
    $ threatexchange match -S pdq <hash>

    # The signals from an earlier match, by the id it printed
    $ threatexchange match m244083ed-f3e3-4468-8104-cc0b9add7f36
    ```

    URLs are downloaded and their contents matched, except with the url
    content type, where each input is the URL to match, as in
    `threatexchange match url https://example.com/page`.

    Without a content type, files and URLs are matched by their extension,
    or by their contents if the extension is unknown. Input where every line
    looks like "<signal type> <value>" (as the hash command prints) is matched
    as signal values. Anything that is not a file, URL, `-` or `--` is a
    signal value, which needs --only-signal (-S) or a leading signal type.

    A match history id is "m" followed by a UUID, and is read as one even if
    a file with the same name exists. A leading content type or signal type
    limits which of its signals are matched. Matching one doesn't record a
    new id. See `threatexchange dataset history`.

    # Output
    The output of this command is in the following format:

    <signal type> - (<Collab Name>) <opinion category> <label1>,<label2>,...

    The category is key to understanding what you might want to do with a match.
    Here's an explanation of the categories. Opinion categories:
    * POSITIVE_CLASS:
      All contributors of this signal believe that matching content should belong
    * INVESTIGATION_SEED:
      This content needs manual investigation to confirm or fanout to find the
      content that fits the collaboration
    * DISPUTED:
      Some members have said that this signal can be used to find content
      that fits the collaboration, but others have said it matches content
      that does not belong in the collaboration.
    * NEGATIVE_CLASS:
      Members have said content that matches does not belong in the
      collaboration, matches the wrong content on their platform, or that this
      is informational content that shouldn't be treated the same as
      POSITIVE_CLASS content.
    * ON_PLATFORM:
      The only opinion is that this signal has matched content on a platform.
      It says nothing about whether that content fits the collaboration.
    """

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        content_types = sorted(settings.content_types.get_content_type_configs())
        ap.add_argument(
            "--only-signal",
            "-S",
            **common.argparse_choices_pre_type_kwargs(
                [s.get_name() for s in settings.get_all_signal_types()],
                settings.get_signal_type,
            ),
            help="limit to this signal type",
        )

        ap.add_argument(
            "--hashes",
            "-H",
            action="store_true",
            help=(
                "match precomputed signals. With multiple signal types and no -S,"
                " each row must start with '<signal_type> <signal_value>' as printed"
                " by ordinary hash output. With -S, a matching prefix is optional."
                " Only needed when a content type is given, or to force input"
                " that could be content to be read as signals."
            ),
        )

        ap.add_argument(
            "inputs",
            nargs=argparse.REMAINDER,
            metavar="[content_type|signal_type] input",
            help=(
                f"optional content type ({', '.join(content_types)}) or signal type,"
                " then files, URLs, - for stdin, -- to interpret the remainder as"
                " text, match history ids (m<uuid>), or signal values."
                " With no inputs, reads stdin."
            ),
        )

        ap.add_argument(
            "--show-false-positives",
            action="store_true",
            help="show matches even if you've marked them false_positive",
        )

        ap.add_argument(
            "--hide-disputed",
            action="store_true",
            help="hide matches if someone has disputed them",
        )
        ap.add_argument(
            "--all",
            "-A",
            action="store_true",
            help="show all matches, not just one per collaboration",
        )
        ap.add_argument(
            "--rotations",
            "-R",
            action="store_true",
            help="for photos, generate and match all 8 simple rotations",
        )

    def __init__(
        self,
        inputs: t.List[str],
        only_signal: t.Optional[t.Type[SignalType]],
        hashes: bool,
        show_false_positives: bool,
        hide_disputed: bool,
        all: bool,
        rotations: bool = False,
    ) -> None:
        self.inputs = restore_dashdash(inputs)
        self.only_signal = only_signal
        self.as_hashes = hashes
        self.show_false_positives = show_false_positives
        self.hide_disputed = hide_disputed
        self.all = all
        self.rotations = rotations

    def execute(self, settings: CLISettings) -> None:
        inputs = self._resolve_inputs(settings)

        if not settings.legacy_index.list():
            if settings.has_configured_exchanges():
                raise CommandError("No indices available. Do you need to fetch?")
            self.stderr("You haven't built any indices, so we'll call `fetch` for you!")
            FetchCommand().execute(settings)

        indices: t.Dict[t.Type[SignalType], t.Optional[SignalTypeIndex]] = {}

        def get_index(s_type: t.Type[SignalType]) -> t.Optional[SignalTypeIndex]:
            if self.only_signal not in (None, s_type):
                return None
            if s_type not in indices:
                indices[s_type] = settings.legacy_index.load(s_type)
                if indices[s_type] is None:
                    logging.info("No index for %s, skipping", s_type.get_name())
            return indices[s_type]

        with settings.history as history:
            for inp in inputs:
                results: t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]]

                if inp.path is None:
                    results = _match_history_record(
                        inp.record, inp.hash_types, get_index
                    )
                elif inp.content_type is None:
                    results = _match_hashes(
                        inp.path,
                        inp.hash_types,
                        get_index,
                        strip_prefix=inp.strip_prefix,
                    )
                else:
                    signal_types = self._signal_types_for_content(
                        settings, inp.content_type
                    )
                    logging.info(
                        "Signal types that apply to %s: %s",
                        inp.path,
                        ", ".join(s.get_name() for s in signal_types) or "None!",
                    )
                    results = []
                    for s_type in signal_types:
                        index = get_index(s_type)
                        if index is None:
                            continue
                        results.extend(
                            (s_type, result)
                            for result in _match_file(
                                inp.path,
                                s_type,
                                index,
                                inp.record,
                                rotations=self.rotations,
                            )
                        )
                    if inp.record.signal_type_name_to_signal:
                        self.stderr(f"m{inp.record.id}")
                        inp.record.content_type_name = inp.content_type.get_name()
                        history.append(inp.record)

                seen = set()  # TODO - maybe take the highest certainty?
                for s_type, r in results:
                    metadatas: t.List[t.Tuple[str, FetchedSignalMetadata]] = (
                        r.match.metadata
                    )
                    distance_str = str(r)

                    for collab, fetched_data in metadatas:
                        key = (s_type, collab)
                        if not self.all and key in seen:
                            continue
                        seen.add(key)

                        print(
                            s_type.get_name(), distance_str, f"({collab})", fetched_data
                        )

        if not any(indices.values()):
            self.stderr("No data to match against")

    def _signal_types_for_content(
        self, settings: CLISettings, content_type: t.Type[ContentType]
    ) -> t.List[t.Type[SignalType]]:
        return signal_types_for_content(settings, content_type, self.only_signal)

    def _resolve_inputs(self, settings: CLISettings) -> t.List[ContentInput]:
        ret = resolve_inputs(
            settings,
            self.inputs,
            only_signal=self.only_signal,
            as_hashes=self.as_hashes,
            verb="match",
        )
        for inp in ret:
            if inp.path is None and self.rotations:
                raise CommandError.user(
                    "--rotations can't be used with match history ids, "
                    "since the hashes of rotations are not recorded"
                )
            if (
                self.rotations
                and inp.content_type is not None
                and not issubclass(inp.content_type, PhotoContent)
            ):
                raise CommandError(
                    "--rotations flag is only available for Photo content type", 2
                )
        return ret


def _match_history_record(
    record: SignalQueryHistoryRecord,
    hash_types: t.Sequence[t.Type[SignalType]],
    get_index: TGetIndex,
) -> t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]]:
    """
    Match the signals recorded by an earlier match.

    Signals of other types, or without an index, are skipped.
    """
    types_by_name = {s_type.get_name(): s_type for s_type in hash_types}
    ret: t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]] = []
    matched_any_type = False
    for st_name, signal in record.signal_type_name_to_signal.items():
        s_type = types_by_name.get(st_name)
        index = None if s_type is None else get_index(s_type)
        if s_type is None or index is None:
            logging.info(
                "Skipping %s from m%s, which doesn't apply", st_name, record.id
            )
            continue
        matched_any_type = True
        ret.extend(_query_signal(s_type, index, signal, f"m{record.id}"))
    if not matched_any_type:
        MatchCommand.stderr(
            f"m{record.id} has no signals that apply, so nothing was matched"
        )
    return ret


def _match_file(
    path: pathlib.Path,
    s_type: t.Type[SignalType],
    index: SignalTypeIndex,
    hist_record: SignalQueryHistoryRecord,
    rotations: bool = False,
) -> t.Sequence[_IndexMatchWithRotation]:
    if issubclass(s_type, MatchesStr):
        matches = index.query(path.read_text())
        return [_IndexMatchWithRotation(match=match) for match in matches]

    assert issubclass(s_type, FileHasher)

    if not rotations:
        hash = s_type.hash_from_file(path)
        if not hash:
            # e.g. a photo below the PDQ quality threshold has no hash to match
            return []
        matches = index.query(hash)
        hist_record.signal_type_name_to_signal[s_type.get_name()] = hash
        return [_IndexMatchWithRotation(match=match) for match in matches]

    # Handle rotations for photos
    with open(path, "rb") as f:
        image_data = f.read()

    rotated_images: t.Dict[RotationType, bytes] = PhotoContent.all_simple_rotations(
        image_data
    )
    all_matches = []

    for rotation_type, rotated_bytes in rotated_images.items():
        # Create a temporary file to hold the image bytes
        with tempfile.NamedTemporaryFile() as temp_file:
            temp_file.write(rotated_bytes)
            temp_file.flush()
            temp_file_path = pathlib.Path(temp_file.name)
            hash = s_type.hash_from_file(temp_file_path)
            if not hash:
                continue
            matches = index.query(hash)

        # Add rotation information if any matches were found
        matches_with_rotations = []
        for match in matches:
            matches_with_rotations.append(
                _IndexMatchWithRotation(match=match, rotation_type=rotation_type)
            )

        all_matches.extend(matches_with_rotations)

    return all_matches


def _match_hashes(
    path: pathlib.Path,
    hash_types: t.Sequence[t.Type[SignalType]],
    get_index: TGetIndex,
    *,
    strip_prefix: bool,
) -> t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]]:
    """
    Match rows of signal values (see parse_hash_rows).

    Known types without an index are skipped, not reinterpreted as another type.
    Collect results before printing so a bad row does not partially print a file.
    """
    ret: t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]] = []
    for s_type, hash in parse_hash_rows(path, hash_types, strip_prefix=strip_prefix):
        index = get_index(s_type)
        if index is None:
            continue
        ret.extend(_query_signal(s_type, index, hash, str(path)))
    return ret


def _query_signal(
    s_type: t.Type[SignalType], index: SignalTypeIndex, signal: str, source: str
) -> t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]]:
    """Validate a signal from source (for error messages), then query it"""
    signal = validate_signal(s_type, signal, source)
    return [
        (s_type, _IndexMatchWithRotation(match=match)) for match in index.query(signal)
    ]
