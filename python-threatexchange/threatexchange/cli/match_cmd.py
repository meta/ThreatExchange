#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Match command for parsing simple data sources against the dataset.
"""

from dataclasses import dataclass, field
import argparse
import logging
import pathlib
import sys
import typing as t
import tempfile

from PIL import Image

from threatexchange import common
from threatexchange.cli import command_base
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.fetch_cmd import FetchCommand
from threatexchange.cli.helpers import (
    parse_match_history_id,
    read_flex_input,
    restore_dashdash,
)
from threatexchange.content_type.content_base import ContentType, RotationType
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.video import VideoContent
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


@dataclass
class _MatchInput:
    """
    One input to match, and how to match it.

    Either content_type is set, and the input is content of that type,
    or it is None, and the input is rows of signal values (see _match_hashes).
    If path is None, the input is a match history id, and its signals are
    in record. Only those of hash_types are matched.
    """

    path: t.Optional[pathlib.Path]
    record: SignalQueryHistoryRecord
    content_type: t.Optional[t.Type[ContentType]] = None
    hash_types: t.Sequence[t.Type[SignalType]] = ()
    strip_prefix: bool = False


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

        if not settings.index.list():
            if settings.exchanges.exchanges_get():
                raise CommandError("No indices available. Do you need to fetch?")
            self.stderr("You haven't built any indices, so we'll call `fetch` for you!")
            FetchCommand().execute(settings)

        indices: t.Dict[t.Type[SignalType], t.Optional[SignalTypeIndex]] = {}

        def get_index(s_type: t.Type[SignalType]) -> t.Optional[SignalTypeIndex]:
            if self.only_signal not in (None, s_type):
                return None
            if s_type not in indices:
                indices[s_type] = settings.index.load(s_type)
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
        signal_types = settings.get_signal_types_for_content(content_type)
        if self.only_signal:
            signal_types = [self.only_signal]
        return [s for s in signal_types if issubclass(s, (FileHasher, MatchesStr))]

    def _resolve_inputs(self, settings: CLISettings) -> t.List[_MatchInput]:
        """
        Work out what each input is, and how to match it.

        A leading content type or signal type name takes priority over a
        file with the same name, which can be given as ./name instead.
        """
        args = list(self.inputs)
        content_type: t.Optional[t.Type[ContentType]] = None
        prefix_signal: t.Optional[t.Type[SignalType]] = None
        signal_names = {s.get_name() for s in settings.get_all_signal_types()}
        if args and args[0] in settings.content_types.get_content_type_configs():
            content_type = settings.get_content_type(args.pop(0))
        elif args and args[0] in signal_names:
            prefix_signal = settings.get_signal_type(args.pop(0))

        if prefix_signal and self.only_signal and self.only_signal is not prefix_signal:
            raise CommandError(
                f"--only-signal {self.only_signal.get_name()} "
                f"conflicts with {prefix_signal.get_name()}",
                2,
            )
        if content_type is FileContent:
            # "file" means infer the type of each input, which is the default
            content_type = None

        if not args:
            if sys.stdin.isatty():
                raise CommandError(
                    "Nothing to match. Give files, URLs, - for stdin, "
                    "-- followed by text, or pipe in input",
                    2,
                )
            args = ["-"]

        # A bare value is a signal value, if we know what type to read it as
        value_type = prefix_signal or self.only_signal
        if content_type is not None and not self.as_hashes:
            value_type = None

        ret: t.List[_MatchInput] = []
        for i, arg in enumerate(args):
            history_id = parse_match_history_id(arg)
            if history_id is not None:
                ret.append(
                    self._history_input(
                        settings, history_id, content_type, prefix_signal
                    )
                )
                continue
            read = read_flex_input(arg, args[i + 1 :])
            if read is None:
                if value_type is None:
                    raise CommandError(
                        f"No such file {arg!r}. To match a signal value, name "
                        "its type, as in `match pdq <value>` or "
                        "`match -S pdq <value>`. To match text, use `match -- <text>`",
                        2,
                    )
                with tempfile.NamedTemporaryFile("w", delete=False) as tmp:
                    tmp.write(arg)
                path = pathlib.Path(tmp.name)
                ret.append(
                    _MatchInput(
                        path,
                        SignalQueryHistoryRecord("raw_hash", "", {}),
                        hash_types=[value_type],
                        strip_prefix=True,
                    )
                )
                continue
            path, kind = read
            record = SignalQueryHistoryRecord(kind, str(path.absolute()), {})
            ret.append(
                self._classify(
                    settings, path, kind, record, content_type, prefix_signal
                )
            )
            if kind == "raw_text":
                break

        for inp in ret:
            if inp.path is None and self.rotations:
                raise CommandError.user(
                    "--rotations can't be used with match history ids, "
                    "since the hashes of rotations are not recorded"
                )
            if inp.content_type is None:
                continue
            if self.only_signal and inp.content_type not in (
                self.only_signal.get_content_types()
            ):
                raise CommandError(
                    f"{self.only_signal.get_name()} does not "
                    f"apply to {inp.content_type.get_name()}",
                    2,
                )
            if self.rotations and not issubclass(inp.content_type, PhotoContent):
                raise CommandError(
                    "--rotations flag is only available for Photo content type", 2
                )
        return ret

    def _history_input(
        self,
        settings: CLISettings,
        history_id: str,
        content_type: t.Optional[t.Type[ContentType]],
        prefix_signal: t.Optional[t.Type[SignalType]],
    ) -> _MatchInput:
        record = settings.history.get(history_id)
        if record is None:
            raise CommandError.user(
                f"No such match history id m{history_id}"
                " - a limited number of ids are retained, and ids can be lost"
                " when running multiple instances of the process in parallel."
            )
        hash_types: t.Sequence[t.Type[SignalType]]
        if content_type is not None:
            hash_types = self._signal_types_for_content(settings, content_type)
        elif prefix_signal is not None:
            hash_types = [prefix_signal]
        else:
            hash_types = settings.get_all_signal_types()
        return _MatchInput(None, record, hash_types=hash_types)

    def _classify(
        self,
        settings: CLISettings,
        path: pathlib.Path,
        kind: str,
        record: SignalQueryHistoryRecord,
        content_type: t.Optional[t.Type[ContentType]],
        prefix_signal: t.Optional[t.Type[SignalType]],
    ) -> _MatchInput:
        def rows(
            hash_types: t.Sequence[t.Type[SignalType]], strip_prefix: bool
        ) -> _MatchInput:
            return _MatchInput(
                path, record, hash_types=hash_types, strip_prefix=strip_prefix
            )

        def content(content_type: t.Type[ContentType]) -> _MatchInput:
            return _MatchInput(path, record, content_type=content_type)

        hashers = [
            s for s in settings.get_all_signal_types() if issubclass(s, FileHasher)
        ]

        if prefix_signal is not None:
            return rows([prefix_signal], strip_prefix=True)
        if self.as_hashes:
            if self.only_signal is not None:
                return rows([self.only_signal], strip_prefix=True)
            if content_type is not None:
                # Infer from the applicable types, even if only one has an index
                hashers = [
                    s
                    for s in settings.get_signal_types_for_content(content_type)
                    if issubclass(s, FileHasher)
                ]
            return rows(hashers, strip_prefix=False)
        if content_type is not None:
            return content(content_type)

        # No type given, so infer one
        if kind != "raw_text":
            try:
                return content(FileContent.map_to_content_type(path))
            except ValueError:
                pass
        text = _read_text(path)
        if text is not None:
            if _looks_like_hash_rows(text, {s.get_name() for s in hashers}):
                return rows(hashers, strip_prefix=False)
            if self.only_signal is not None and TextContent not in (
                self.only_signal.get_content_types()
            ):
                # Not text for this signal type, so it must be its values
                return rows([self.only_signal], strip_prefix=True)
            return content(TextContent)
        image_type = _sniff_image_type(path)
        if image_type is not None:
            return content(image_type)
        raise CommandError(
            f"Can't tell what kind of content {record.content_ref} is. "
            "Give its content type first, as in `match photo <file>`",
            2,
        )


def _read_text(path: pathlib.Path) -> t.Optional[str]:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None


def _looks_like_hash_rows(text: str, signal_names: t.Container[str]) -> bool:
    """
    Whether every non-empty line looks like hash command output.

    That is "<signal type> <value>", with no leading whitespace, which rules
    out the hash command's photo preprocessing output.
    """
    lines = [line for line in text.splitlines() if line.strip()]
    for line in lines:
        parts = line.split(None, 1)
        if line[0].isspace() or len(parts) != 2 or parts[0] not in signal_names:
            return False
    return bool(lines)


def _sniff_image_type(path: pathlib.Path) -> t.Optional[t.Type[ContentType]]:
    try:
        with Image.open(path) as img:
            if getattr(img, "is_animated", False):
                return VideoContent
            return PhotoContent
    except (OSError, ValueError):
        return None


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
    hash_types: t.Sequence[t.Type[SignalType]],
    get_index: TGetIndex,
    *,
    strip_prefix: bool,
) -> t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]]:
    """
    Route ordinary hash rows in input order, or use the sole candidate type.

    With more than one type, every row must start with its type's name.
    Known types without an index are skipped, not reinterpreted as another type.
    Collect results before printing so a bad row does not partially print a file.
    """
    hash_types_by_name = (
        {s.get_name(): s for s in hash_types} if len(hash_types) > 1 else {}
    )
    ret: t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]] = []
    if not hash_types:
        return ret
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
        else:
            (s_type,) = hash_types
            if strip_prefix:
                hash = _strip_signal_type_prefix(hash, s_type)
        index = get_index(s_type)
        if index is None:
            continue
        ret.extend(_query_signal(s_type, index, hash, str(path)))
    return ret


def _query_signal(
    s_type: t.Type[SignalType], index: SignalTypeIndex, signal: str, source: str
) -> t.List[t.Tuple[t.Type[SignalType], _IndexMatchWithRotation]]:
    """Validate a signal from source (for error messages), then query it"""
    try:
        signal = s_type.validate_signal_str(signal)
    except Exception:
        logging.exception("%s failed verification on %s", s_type.get_name(), signal)
        signal_repr = repr(signal)
        if len(signal_repr) > 50:
            signal_repr = signal_repr[:47] + "..."
        raise CommandError(
            f"{signal_repr} from {source} is not a valid hash for {s_type.get_name()}",
            2,
        )
    return [
        (s_type, _IndexMatchWithRotation(match=match)) for match in index.query(signal)
    ]
