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
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.helpers import FlexFileInput, FlexFilesWithSourceInputAction
from threatexchange.exchanges.fetch_state import FetchedSignalMetadata

from threatexchange.signal_type.index import (
    IndexMatch,
    SignalTypeIndex,
    IndexMatchUntyped,
    SignalSimilarityInfo,
    T,
)
from threatexchange.cli.exceptions import CommandError
from threatexchange.signal_type.signal_base import BytesHasher, SignalType
from threatexchange.cli.cli_config import CLISettings
from threatexchange.content_type.content_base import ContentType, RotationType
from threatexchange.content_type.photo import PhotoContent

from threatexchange.signal_type.signal_base import MatchesStr, TextHasher, FileHasher
from threatexchange.cli import command_base
from threatexchange.storage.interfaces import HistoryRecord, SourceHashes, TypedHash

TMatcher = t.Callable[[pathlib.Path], t.List[IndexMatch]]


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
    You can pass in data to the command in a few different ways:
    ```
    # As an input file that contains one signal
    $ threatexchange match photo my_photo.jpg

    # As stdin
    $ echo This is my cool text | threatexchange match text -

    # Inline
    $ threatexchange match text -- This is my cool text
    ```

    # Output
    ```
    $ threatexchange match video first.mp4 second.mp4
    0bc187b7-fde0-4fa8-ab6b-14b32bb453cd
    c553e5bb-8f98-47a4-8375-a57da8fbe507
    video_md5 - (Sample Signals) INVESTIGATION_SEED
    video_sha256 - (Sample Signals) INVESTIGATION_SEED
    ```

    The first two lines are match IDs on stderr, one per input. The first
    video has no matches, so both rows on stdout are for the second video.
    With --hashes on stdin, each nonblank row gets its own ID.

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
    """

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        ap.add_argument(
            "content_type",
            **common.argparse_choices_pre_type_kwargs(
                sorted(settings.get_content_type_configs().keys()),
                settings.get_content_type,
            ),
            help="what kind of content to match",
        )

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
            ),
        )

        ap.add_argument(
            "files",
            nargs=argparse.REMAINDER,
            action=FlexFilesWithSourceInputAction,
            help="list of files or -- to interpret remainder as a string",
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
        content_type: t.Type[ContentType],
        only_signal: t.Optional[t.Type[SignalType]],
        hashes: bool,
        files: list[FlexFileInput],
        show_false_positives: bool,
        hide_disputed: bool,
        all: bool,
        rotations: bool = False,
    ) -> None:
        self.content_type = content_type
        self.only_signal = only_signal
        self.as_hashes = hashes
        self.show_false_positives = show_false_positives
        self.hide_disputed = hide_disputed
        self.files = files
        self.all = all
        self.rotations = rotations

        if only_signal and content_type not in only_signal.get_content_types():
            raise CommandError(
                f"{only_signal.get_name()} does not "
                f"apply to {content_type.get_name()}",
                2,
            )

        if self.rotations and not issubclass(content_type, PhotoContent):
            raise CommandError(
                "--rotations flag is only available for Photo content type", 2
            )

    def execute(self, settings: CLISettings) -> None:
        if not settings.index.list():
            if not settings.in_demo_mode:
                raise CommandError("No indices available. Do you need to fetch?")
            self.stderr("You haven't built any indices, so we'll call `fetch` for you!")
            FetchCommand().execute(settings)

        signal_types = settings.get_signal_types_for_content(self.content_type)

        if self.only_signal:
            signal_types = [self.only_signal]
        types: t.Tuple[type, ...] = (FileHasher, MatchesStr)
        if self.as_hashes:
            types = (BytesHasher, TextHasher, FileHasher)
        signal_types = [s for s in signal_types if issubclass(s, types)]
        # Infer from the applicable types, even if only one of them has an index.
        hash_types_by_name = (
            {s.get_name(): s for s in signal_types}
            if self.as_hashes and len(signal_types) > 1
            else {}
        )

        logging.info(
            "Signal types that apply: %s",
            ", ".join(s.get_name() for s in signal_types) or "None!",
        )

        indices: t.Dict[t.Type[SignalType], SignalTypeIndex] = {}
        for s_type in signal_types:
            index = settings.index.load(s_type)
            if index is None:
                logging.info("No index for %s, skipping", s_type.get_name())
                continue
            indices[s_type] = index

        can_match_hashes = bool(indices or hash_types_by_name)
        if not can_match_hashes and not (
            self.as_hashes
            and signal_types
            and any(source.kind == "stdin" for source in self.files)
        ):
            self.stderr("No data to match against")
            return

        records: list[HistoryRecord] = []
        rows: list[str] = []
        try:
            for source in self.files:
                hashes: list[TypedHash] = []
                results: t.Iterable[
                    t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]
                ]
                if self.as_hashes:
                    if not can_match_hashes and source.kind != "stdin":
                        continue
                    results, parsed_hashes = _match_hashes(
                        source.path,
                        indices,
                        hash_types_by_name,
                        strip_prefix=self.only_signal is not None,
                    )
                    if source.kind == "stdin":
                        records.extend(
                            _history_record(source, () if hash is None else (hash,))
                            for hash in parsed_hashes
                        )
                    else:
                        hashes.extend(
                            hash for hash in parsed_hashes if hash is not None
                        )
                else:
                    results = (
                        (s_type, result)
                        for s_type, index in indices.items()
                        for result in _match_file(
                            source.path, s_type, index, hashes, rotations=self.rotations
                        )
                    )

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
                        rows.append(
                            f"{s_type.get_name()} {distance_str} ({collab}) {str(fetched_data)}"
                        )
                if not self.as_hashes or source.kind != "stdin":
                    records.append(_history_record(source, tuple(hashes)))

            if records:
                try:
                    match_ids = settings.query_history.append_many(records)
                except (OSError, ValueError):
                    self.stderr("Unable to save match history")
                else:
                    for match_id in match_ids:
                        self.stderr(match_id, flush=True)
        finally:
            # An invalid later input must not hide results from earlier inputs.
            for row in rows:
                print(row)

        if not indices:
            self.stderr("No data to match against")


def _history_record(
    source: FlexFileInput, hashes: tuple[TypedHash, ...]
) -> HistoryRecord:
    return HistoryRecord((SourceHashes(source.kind, source.reference, hashes),))


def _match_file(
    path: pathlib.Path,
    s_type: t.Type[SignalType],
    index: SignalTypeIndex,
    hashes: list[TypedHash],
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
        if s_type.supports_query_history():
            hashes.append(TypedHash(s_type.get_name(), hash))
        matches = index.query(hash)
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
            if s_type.supports_query_history():
                hashes.append(TypedHash(s_type.get_name(), hash))
            matches = index.query(hash)

        # Add rotation information if any matches were found
        matches_with_rotations = []
        for match in matches:
            matches_with_rotations.append(
                _IndexMatchWithRotation(match=match, rotation_type=rotation_type)
            )

        all_matches.extend(matches_with_rotations)

    return all_matches


def _strip_signal_type_prefix(line: str, s_type: t.Type[SignalType]) -> str:
    """
    Remove a leading "<signal_type name> " from a line, if present.

    This is the format the hash command prints, e.g. "pdq <hash>".

    This is ambiguous for a signal type whose values can start with its own
    name, since "<name> foo" would be read as "foo". None of the signal types
    that --hashes supports (hash-based ones, such as pdq or the md5 types) can
    look like that today.
    """
    parts = line.split(None, 1)
    if len(parts) == 2 and parts[0] == s_type.get_name():
        return parts[1]
    return line


def _match_hashes(
    path: pathlib.Path,
    indices: t.Mapping[t.Type[SignalType], SignalTypeIndex],
    hash_types_by_name: t.Mapping[str, t.Type[SignalType]],
    *,
    strip_prefix: bool,
) -> tuple[
    list[tuple[type[SignalType], _IndexMatchWithRotation]], list[TypedHash | None]
]:
    """
    Route ordinary hash rows in input order, or use the sole candidate type.

    Known types without an index are skipped, not reinterpreted as another type.
    Return one history slot per nonblank row; an unsaved value occupies a slot
    so stdin can still get an ID for the row. Collect results before printing
    so a bad row does not partially print a file.
    """
    ret: t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]] = []
    parsed_hashes: list[TypedHash | None] = []
    for line_number, line in enumerate(path.read_text().splitlines(), 1):
        hash = line.strip()
        if not hash:
            continue
        if hash_types_by_name:
            parts = hash.split(None, 1)
            # The unletterbox format has a leading space; ordinary hash rows do not.
            if (
                line[0].isspace()
                or len(parts) != 2
                or parts[0] not in hash_types_by_name
            ):
                choices = ", ".join(hash_types_by_name)
                raise CommandError(
                    f"{path}:{line_number}: expected '<signal_type> <signal_value>' "
                    f"at the start of the line (one of: {choices}); "
                    "use --only-signal (-S) for bare values",
                    2,
                )
            s_type = hash_types_by_name[parts[0]]
            hash = parts[1]
        elif indices:
            (s_type,) = indices
            if strip_prefix:
                hash = _strip_signal_type_prefix(hash, s_type)
        else:
            parsed_hashes.append(None)
            continue
        index = indices.get(s_type)
        if index is None:
            parsed_hashes.append(None)
            continue
        try:
            hash = s_type.validate_signal_str(hash)
        except Exception:
            logging.exception("%s failed verification on %s", s_type.get_name(), hash)
            hash_repr = repr(hash)
            if len(hash_repr) > 50:
                hash_repr = hash_repr[:47] + "..."
            raise CommandError(
                f"{hash_repr} from {path} is not a valid hash for {s_type.get_name()}",
                2,
            )
        parsed_hashes.append(
            TypedHash(s_type.get_name(), hash)
            if issubclass(s_type, FileHasher)
            and s_type.supports_query_history(precomputed=True)
            else None
        )
        matches = index.query(hash)
        ret.extend((s_type, _IndexMatchWithRotation(match=match)) for match in matches)
    return ret, parsed_hashes
