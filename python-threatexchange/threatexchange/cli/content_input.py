# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Work out what the inputs of commands like match and label are.

Inputs are an optional content type or signal type name, followed by files,
URLs, - for stdin, -- for text, match history ids, or signal values.
See MatchCommand for the full description.
"""

import contextlib
from dataclasses import dataclass
import logging
import pathlib
import sys
import typing as t

from PIL import Image

from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.helpers import (
    InputKind,
    line_tokens,
    parse_match_history_id,
    read_flex_input,
)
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
from threatexchange.signal_type.signal_base import (
    DerivedFromContent,
    FileHasher,
    MatchesStr,
    SignalType,
)


@dataclass
class ParsedInput:
    """
    One piece of content, and where it came from.

    Each row of signal values is its own ParsedInput.
    """

    content: ContentType
    kind: InputKind
    content_ref: str  # As in SignalQueryHistoryRecord
    name: str  # As it was given, for messages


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
) -> t.List[ParsedInput]:
    """
    Turn the inputs into content, in order.

    Signal values and match history ids are SignalsContent: one for each row
    of signal values, or for each id. Everything is validated.

    With no inputs, each line of stdin is read as if it was the arguments,
    after the leading type if there is one.

    A leading content type or signal type name takes priority over a
    file with the same name, which can be given as ./name instead.
    verb is the command name, for error messages.
    """
    args = list(args)
    leading_type = args[:1]  # If it turns out that there are no inputs
    content_type: t.Optional[t.Type[ContentType]] = None
    prefix_signal: t.Optional[t.Type[SignalType]] = None
    signal_names = {s.get_name() for s in settings.get_all_signal_types()}
    content_names = settings.content_types.get_content_type_configs().keys()
    if args and args[0] in content_names:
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
        if not as_hashes:
            names = set() if leading_type else content_names | signal_names
            from_lines: t.List[ParsedInput] = []
            for line in _read_stdin_lines(leading_type):
                tokens = leading_type + line_tokens(line, names)
                if tokens[-1] == "-" and "--" not in tokens:
                    raise CommandError.user("- can't be used in a line of stdin")
                # --only-signal skips rows of other signals, as in a file of
                # rows, rather than conflicting with them
                is_row = tokens[0] in signal_names - content_names
                from_lines += resolve_inputs(
                    settings,
                    tokens,
                    only_signal=None if is_row else only_signal,
                    as_hashes=False,
                    verb=verb,
                )
            return from_lines
        args = ["-"]  # --hashes already reads one signal per line

    # A bare value is a signal value, if we know what type to read it as
    value_type = prefix_signal or only_signal
    if content_type is not None and not as_hashes:
        value_type = None

    ret: t.List[ParsedInput] = []
    for i, arg in enumerate(args):
        history_id = parse_match_history_id(arg)
        if history_id is not None:
            signals = _read_history(
                settings, history_id, content_type, prefix_signal, only_signal
            )
            ret.append(ParsedInput(signals, InputKind.HISTORY, "", f"m{history_id}"))
            continue
        if (
            content_type is URLContent
            and not as_hashes
            and arg.strip() not in ("-", "--")
        ):
            # The URL is the content, as in the hash command. Downloading it,
            # as read_flex_input does, would match the page's body instead,
            # and that never matches a URL signal.
            with _invalid_content_error(arg):
                url = URLContent.fromStr(arg)
            ret.append(ParsedInput(url, InputKind.URL, arg, arg))
            continue
        read = read_flex_input(arg, args[i + 1 :])
        if read is None:
            if value_type is None:
                raise CommandError(
                    f"No such file {arg!r}. To {verb} a signal value, name "
                    f"its type, as in `{verb} pdq <value>` or "
                    f"`{verb} -S pdq <value>`. To {verb} text, use `{verb} -- <text>`, "
                    f"or pipe it to `{verb} -`",
                    2,
                )
            rows = _parse_rows(arg, arg, [value_type], strip_prefix=True)
            ret.extend(ParsedInput(c, InputKind.RAW_HASH, "", arg) for c in rows)
            continue
        path, kind = read
        name = arg.strip()
        contents = _read_contents(
            settings,
            path,
            kind,
            name,
            content_type,
            prefix_signal,
            only_signal=only_signal,
            as_hashes=as_hashes,
            verb=verb,
        )
        ref = str(path.absolute())
        ret.extend(ParsedInput(c, kind, ref, name) for c in contents)
        if kind is InputKind.RAW_TEXT:
            break

    for inp in ret:
        if isinstance(inp.content, SignalsContent) or only_signal is None:
            continue
        if type(inp.content) not in only_signal.get_content_types():
            raise CommandError(
                f"{only_signal.get_name()} does not apply to {inp.content.get_name()}",
                2,
            )
    return ret


def _read_stdin_lines(leading_type: t.Sequence[str]) -> t.List[str]:
    """All the lines of stdin that aren't blank, or CommandError if none"""
    try:
        lines = [line for line in sys.stdin if line.strip()]
        if any("\0" in line for line in lines):
            # Some locales decode any bytes, but no file name or URL has these
            raise ValueError("null character in stdin")
    except ValueError as e:  # Includes UnicodeDecodeError
        raise CommandError.user(
            "stdin isn't text. It's read as one input per line, such as file "
            "names. Use - to read all of it as one input"
        ) from e
    if not lines:
        # Also for a line that's only a type, as stdin has been read by then
        raise CommandError.user(" after ".join(["No inputs given", *leading_type]))
    return lines


def check_signals_can_match(inputs: t.Iterable[ParsedInput]) -> None:
    """
    Raise CommandError for signals that can't be used to find matches.

    Only signals computed from content can stand in for it. The index of an
    authored type, such as trend_query, looks for its signals in text, so a
    signal's own string would only match by accident.
    """
    for inp in inputs:
        if not isinstance(inp.content, SignalsContent):
            continue
        for s_type in inp.content.signals:
            if not issubclass(s_type, DerivedFromContent):
                name = s_type.get_name()
                raise CommandError.user(
                    f"{name} signals can't be matched, only the content they apply "
                    f"to. For text, use `threatexchange match -S {name} -- <text>`"
                )


@contextlib.contextmanager
def _invalid_content_error(name: str) -> t.Iterator[None]:
    """Raise a CommandError if content can't be made, for whatever reason"""
    try:
        yield
    except Exception as e:
        raise CommandError.user(f"{name}: {e}") from e


def _make_content(
    content_type: t.Type[ContentType], path: pathlib.Path, name: str
) -> ContentType:
    """Make content of this type from a file, or raise CommandError"""
    with _invalid_content_error(name):
        if issubclass(content_type, StrBackedContent):
            return content_type.fromStr(path.read_text(encoding="utf-8"))
        if issubclass(content_type, FileBackedContent):
            return content_type.fromPath(path)
        raise ValueError(f"{content_type.get_name()} content can't be read")


def _read_history(
    settings: CLISettings,
    history_id: str,
    content_type: t.Optional[t.Type[ContentType]],
    prefix_signal: t.Optional[t.Type[SignalType]],
    only_signal: t.Optional[t.Type[SignalType]],
) -> SignalsContent:
    record = settings.history.get(history_id)
    if record is None:
        raise CommandError.user(
            f"No such match history id m{history_id}"
            " - a limited number of ids are retained"
        )
    hash_types: t.Sequence[t.Type[SignalType]]
    if content_type is not None:
        hash_types = signal_types_for_content(settings, content_type, only_signal)
    elif prefix_signal is not None:
        hash_types = [prefix_signal]
    else:
        hash_types = settings.get_all_signal_types()
    by_name = {s.get_name(): s for s in hash_types}
    signals = [
        _parse_signal(by_name[name], value, f"m{record.id}")
        for name, value in record.signal_type_name_to_signal.items()
        if name in by_name
    ]
    return SignalsContent(signals)


def _read_contents(
    settings: CLISettings,
    path: pathlib.Path,
    kind: InputKind,
    name: str,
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
            raise CommandError(f"{name}: not text, so not signal values", 2)
        return _parse_rows(text, name, hash_types, strip_prefix=strip_prefix)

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
        return [_make_content(content_type, path, name)]

    # No type given, so infer one
    if kind is not InputKind.RAW_TEXT:
        try:
            refined = FileContent.fromPath(path).refine()
        except Exception:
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
        return [_make_content(image_type, path, name)]
    raise CommandError(
        f"Can't tell what kind of content {name} is. "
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
    except Exception:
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
    source_name: str,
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
                    f"{source_name}:{line_number}: expected '<signal_type> <signal_value>' "
                    f"at the start of the line (one of: {choices}); "
                    "use --only-signal (-S) for bare values",
                    2,
                )
            s_type, hash = hash_types_by_name[parts[0]], parts[1]
        else:
            (s_type,) = hash_types
            if strip_prefix:
                hash = _strip_signal_type_prefix(hash, s_type)
        ret.append(SignalsContent([_parse_signal(s_type, hash, source_name)]))
    return ret


def _parse_signal(
    s_type: t.Type[SignalType], signal: str, source_name: str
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
            f"{signal_repr} from {source_name} is not a valid hash for {s_type.get_name()}",
            2,
        )
