# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Work out what the inputs of commands like match and label are.

Inputs are an optional content type or signal type name, followed by files,
URLs, - for stdin, -- for text, match history ids, or signal values.
See MatchCommand for the full description.
"""

from dataclasses import dataclass
import logging
import pathlib
import sys
import typing as t

from PIL import Image

from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.helpers import parse_match_history_id, read_flex_input
from threatexchange.content_type.content_base import (
    ContentType,
    FileBackedContent,
    StrBackedContent,
)
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.signals import SignalsContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type.signal_base import FileHasher, MatchesStr, SignalType


@dataclass(frozen=True, eq=False)
class InputSource:
    """
    Where content came from.

    All the content read from one input has the same instance.
    """

    # As in SignalQueryHistoryRecord, or "history" for a match history id
    kind: str
    content_ref: str
    name: str  # As it was given, for messages


TParsedInput = t.Tuple[ContentType, InputSource]


def signal_types_for_content(
    settings: CLISettings,
    content_type: t.Type[ContentType],
    only_signal: t.Optional[t.Type[SignalType]],
) -> t.List[t.Type[SignalType]]:
    """The signal types that can be read from content, limited to only_signal"""
    signal_types = settings.get_signal_types_for_content(content_type)
    if only_signal:
        signal_types = [only_signal]
    return [s for s in signal_types if issubclass(s, (FileHasher, MatchesStr))]


def resolve_inputs(
    settings: CLISettings,
    args: t.Sequence[str],
    *,
    only_signal: t.Optional[t.Type[SignalType]],
    as_hashes: bool,
    verb: str,
) -> t.List[TParsedInput]:
    """
    Turn the inputs into content, in order.

    Signal values and match history ids are SignalsContent: one for each row
    of signal values, or for each id. Everything is validated.

    A leading content type or signal type name takes priority over a
    file with the same name, which can be given as ./name instead.
    verb is the command name, for error messages.
    """
    args = list(args)
    content_type: t.Optional[t.Type[ContentType]] = None
    prefix_signal: t.Optional[t.Type[SignalType]] = None
    signal_names = {s.get_name() for s in settings.get_all_signal_types()}
    if args and args[0] in settings.content_types.get_content_type_configs():
        content_type = settings.get_content_type(args.pop(0))
    elif args and args[0] in signal_names:
        prefix_signal = settings.get_signal_type(args.pop(0))

    if prefix_signal and only_signal and only_signal is not prefix_signal:
        raise CommandError(
            f"--only-signal {only_signal.get_name()} "
            f"conflicts with {prefix_signal.get_name()}",
            2,
        )
    if content_type is FileContent:
        # "file" means infer the type of each input, which is the default
        content_type = None

    if not args:
        if sys.stdin.isatty():
            raise CommandError(
                f"Nothing to {verb}. Give files, URLs, - for stdin, "
                "-- followed by text, or pipe in input",
                2,
            )
        args = ["-"]

    # A bare value is a signal value, if we know what type to read it as
    value_type = prefix_signal or only_signal
    if content_type is not None and not as_hashes:
        value_type = None

    ret: t.List[TParsedInput] = []
    for i, arg in enumerate(args):
        history_id = parse_match_history_id(arg)
        if history_id is not None:
            ret.append(
                _history_input(
                    settings, history_id, content_type, prefix_signal, only_signal
                )
            )
            continue
        if (
            content_type is URLContent
            and not as_hashes
            and arg.strip() not in ("-", "--")
        ):
            # The URL is the content, as in the hash command. Downloading it,
            # as read_flex_input does, would match the page's body instead,
            # and that never matches a URL signal.
            source = InputSource("url", arg, arg)
            ret.append((_validated(source, URLContent.fromStr, arg), source))
            continue
        read = read_flex_input(arg, args[i + 1 :])
        if read is None:
            if value_type is None:
                raise CommandError(
                    f"No such file {arg!r}. To {verb} a signal value, name "
                    f"its type, as in `{verb} pdq <value>` or "
                    f"`{verb} -S pdq <value>`. To {verb} text, use `{verb} -- <text>`",
                    2,
                )
            source = InputSource("raw_hash", "", arg)
            rows = _parse_rows(arg, source, [value_type], strip_prefix=True)
            ret.extend((content, source) for content in rows)
            continue
        path, kind = read
        source = InputSource(kind, str(path.absolute()), arg.strip())
        contents = _read_contents(
            settings,
            path,
            source,
            content_type,
            prefix_signal,
            only_signal=only_signal,
            as_hashes=as_hashes,
            verb=verb,
        )
        ret.extend((content, source) for content in contents)
        if kind == "raw_text":
            break

    for content, _ in ret:
        if isinstance(content, SignalsContent) or only_signal is None:
            continue
        if type(content) not in only_signal.get_content_types():
            raise CommandError(
                f"{only_signal.get_name()} does not apply to {content.get_name()}",
                2,
            )
    return ret


def _make_content(
    content_type: t.Type[ContentType], path: pathlib.Path, source: InputSource
) -> ContentType:
    """Make content of this type from a file, or raise CommandError"""
    if issubclass(content_type, StrBackedContent):
        make = content_type.fromStr
        return _validated(source, lambda p: make(p.read_text(encoding="utf-8")), path)
    if issubclass(content_type, FileBackedContent):
        return _validated(source, content_type.fromPath, path)
    raise CommandError(f"{content_type.get_name()} content can't be read", 2)


# What making content from a bad file raises. Pillow's error for images that
# are too large isn't a ValueError.
_INVALID_CONTENT = (ValueError, OSError, Image.DecompressionBombError)

_T = t.TypeVar("_T")


def _validated(
    source: InputSource, make: t.Callable[[_T], ContentType], value: _T
) -> ContentType:
    try:
        return make(value)
    except _INVALID_CONTENT as e:
        raise CommandError(f"{source.name}: {e}", 2) from e


def _history_input(
    settings: CLISettings,
    history_id: str,
    content_type: t.Optional[t.Type[ContentType]],
    prefix_signal: t.Optional[t.Type[SignalType]],
    only_signal: t.Optional[t.Type[SignalType]],
) -> TParsedInput:
    record = settings.history.get(history_id)
    if record is None:
        raise CommandError.user(
            f"No such match history id m{history_id}"
            " - a limited number of ids are retained, and ids can be lost"
            " when running multiple instances of the process in parallel."
        )
    hash_types: t.Sequence[t.Type[SignalType]]
    if content_type is not None:
        hash_types = signal_types_for_content(settings, content_type, only_signal)
    elif prefix_signal is not None:
        hash_types = [prefix_signal]
    else:
        hash_types = settings.get_all_signal_types()
    by_name = {s.get_name(): s for s in hash_types}
    source = InputSource("history", "", f"m{record.id}")
    signals = [
        _parse_signal(by_name[name], value, source)
        for name, value in record.signal_type_name_to_signal.items()
        if name in by_name
    ]
    return SignalsContent(signals), source


def _read_contents(
    settings: CLISettings,
    path: pathlib.Path,
    source: InputSource,
    content_type: t.Optional[t.Type[ContentType]],
    prefix_signal: t.Optional[t.Type[SignalType]],
    *,
    only_signal: t.Optional[t.Type[SignalType]],
    as_hashes: bool,
    verb: str,
) -> t.Sequence[ContentType]:
    """Read one content from a file, or one for each row of signal values"""

    def rows(
        hash_types: t.Sequence[t.Type[SignalType]], strip_prefix: bool
    ) -> t.Sequence[ContentType]:
        text = read_text(path)
        if text is None:
            raise CommandError(f"{source.name}: not text, so not signal values", 2)
        return _parse_rows(text, source, hash_types, strip_prefix=strip_prefix)

    hashers = [s for s in settings.get_all_signal_types() if issubclass(s, FileHasher)]

    if prefix_signal is not None:
        return rows([prefix_signal], strip_prefix=True)
    if as_hashes:
        if only_signal is not None:
            return rows([only_signal], strip_prefix=True)
        if content_type is not None:
            # Infer from the applicable types, even if only one has an index
            hashers = [
                s
                for s in settings.get_signal_types_for_content(content_type)
                if issubclass(s, FileHasher)
            ]
        return rows(hashers, strip_prefix=False)
    if content_type is not None:
        return [_make_content(content_type, path, source)]

    # No type given, so infer one
    if source.kind != "raw_text":
        try:
            refined = FileContent.fromPath(path).refine()
        except _INVALID_CONTENT:
            pass  # An image extension, but not a readable image
        else:
            if not isinstance(refined, FileContent):
                return [refined]
    text = read_text(path)
    if text is not None:
        if _looks_like_hash_rows(text, {s.get_name() for s in hashers}):
            return rows(hashers, strip_prefix=False)
        if only_signal is not None and TextContent not in (
            only_signal.get_content_types()
        ):
            # Not text for this signal type, so it must be its values
            return rows([only_signal], strip_prefix=True)
        return [TextContent.fromStr(text)]
    image_type = _sniff_image_type(path)
    if image_type is not None:
        return [_make_content(image_type, path, source)]
    raise CommandError(
        f"Can't tell what kind of content {source.content_ref} is. "
        f"Give its content type first, as in `{verb} photo <file>`",
        2,
    )


def read_text(path: pathlib.Path) -> t.Optional[str]:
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
    except _INVALID_CONTENT:
        return None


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


def _parse_rows(
    text: str,
    source: InputSource,
    hash_types: t.Sequence[t.Type[SignalType]],
    *,
    strip_prefix: bool,
) -> t.List[SignalsContent]:
    """
    Read rows of signal values, routing each to its type in input order.

    With more than one type, every row must start with its type's name.
    Otherwise every row is a value of the sole type.
    """
    hash_types_by_name = (
        {s.get_name(): s for s in hash_types} if len(hash_types) > 1 else {}
    )
    ret: t.List[SignalsContent] = []
    if not hash_types:
        return ret
    for line_number, line in enumerate(text.splitlines(), 1):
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
                    f"{source.name}:{line_number}: expected '<signal_type> <signal_value>' "
                    f"at the start of the line (one of: {choices}); "
                    "use --only-signal (-S) for bare values",
                    2,
                )
            s_type, hash = hash_types_by_name[parts[0]], parts[1]
        else:
            (s_type,) = hash_types
            if strip_prefix:
                hash = _strip_signal_type_prefix(hash, s_type)
        ret.append(SignalsContent([_parse_signal(s_type, hash, source)]))
    return ret


def _parse_signal(
    s_type: t.Type[SignalType], signal: str, source: InputSource
) -> SignalType:
    try:
        return s_type.fromStr(s_type.validate_signal_str(signal))
    except NotImplementedError as e:
        raise CommandError(
            f"{s_type.get_name()} values can't be read: "
            f"{s_type.__name__} doesn't implement fromStr()",
            2,
        ) from e
    except Exception:
        logging.exception("%s failed verification on %s", s_type.get_name(), signal)
        signal_repr = repr(signal)
        if len(signal_repr) > 50:
            signal_repr = signal_repr[:47] + "..."
        raise CommandError(
            f"{signal_repr} from {source.name} is not a valid hash for {s_type.get_name()}",
            2,
        )
