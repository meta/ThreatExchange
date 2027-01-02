#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Hash command to convert content into signatures.
"""

import argparse
import mimetypes
import pathlib
import shutil
import sys
import tempfile
import typing as t
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

import requests

from threatexchange import common
from threatexchange.cli.cli_config import CLISettings
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.helpers import is_file
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.file import FileContent
from threatexchange.content_type.content_base import RotationType
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.url import URLContent
from threatexchange.content_type.video import VideoContent

from threatexchange.signal_type.signal_base import FileHasher, SignalType2
from threatexchange.cli import command_base


class HashCommand(command_base.Command):
    """
    Take content and convert it into signatures (aka hashes)

    # Input
    Inputs are files, URLs, or text. The content type is optional: without
    it, files and downloaded URLs are typed by their extension (for a URL
    without one, by the Content-Type the server reports).
    ```
    # Files and URLs, content type detected
    $ threatexchange hash my_photo.jpg my_video.mp4 https://example.com/a.png

    # Content type given, for every input after it
    $ threatexchange hash photo ambiguous_file.abc

    # With the url content type, each input is a URL to hash, not to download
    $ threatexchange hash url www.facebook.com

    # Text: everything after -- is one input, as text (the default), a url,
    # or another text-like type, but not photo or video. You may need an
    # extension (such as tlsh) to hash text.
    $ threatexchange hash -- This is my cool text

    # No inputs: read stdin, one input per line, each optionally
    # starting with a content type
    $ printf 'photo foo.jpg\nvideo foo.abc\nfolder/file.mp4\n' | threatexchange hash
    ```

    A file named like a content type (e.g. "photo") must be written as ./photo.
    Flags must come before the inputs.

    # Output
    <SignalType> <hash string>
    """

    @classmethod
    def init_argparse(cls, settings: CLISettings, ap: argparse.ArgumentParser) -> None:
        signal_types = [
            s for s in settings.get_all_signal_types() if issubclass(s, FileHasher)
        ]

        content_choices = sorted(
            settings.content_types.get_content_type_configs().keys()
        )
        signal_choices = sorted(
            s.get_name() for s in signal_types if issubclass(s, FileHasher)
        )

        ap.add_argument(
            "inputs",
            nargs=argparse.REMAINDER,
            metavar="[{%s}] input" % ",".join(content_choices),
            help=(
                "optional content type, then files, URLs, or -- to hash the rest "
                "as text. With no inputs, reads one input per line from stdin"
            ),
        )

        ap.add_argument(
            "--signal-type",
            "-S",
            **common.argparse_choices_pre_type_kwargs(
                choices=signal_choices,
                type=settings.get_signal_type,
            ),
            help="only generate these signal types",
        )

        ap.add_argument(
            "--photo-preprocess",
            choices=["unletterbox", "rotations"],
            help=(
                "Apply one of the preprocessing steps to the image before hashing. "
                "'unletterbox' removes black borders, and 'rotations' generates all 8 "
                "simple rotations."
            ),
        )

        ap.add_argument(
            "--black-threshold",
            type=int,
            default=15,
            help=(
                "Set the black threshold for unletterboxing (default: 15)."
                "Only applies when 'unletterbox' is selected in --preprocess."
            ),
        )

        ap.add_argument(
            "--save-preprocess",
            action="store_true",
            help="save the preprocessed image data as new files",
        )

    def __init__(
        self,
        signal_type: t.Optional[t.Type[SignalType2]],
        inputs: t.List[str],
        photo_preprocess: t.Optional[str] = None,
        black_threshold: int = 0,
        save_preprocess: bool = False,
    ) -> None:
        self.signal_type = signal_type
        self.photo_preprocess = photo_preprocess
        self.black_threshold = black_threshold
        self.save_preprocess = save_preprocess
        self.inputs = _restore_dashdash(inputs)

    def execute(self, settings: CLISettings) -> None:
        tmpdir = _LazyTempDir()
        try:
            self._execute(settings, tmpdir)
        finally:
            # Keep downloads if their preprocessed copies were saved beside them
            if not self.save_preprocess:
                tmpdir.cleanup()

    def _execute(self, settings: CLISettings, tmpdir: "_LazyTempDir") -> None:
        names = set(settings.content_types.get_content_type_configs())
        if self.inputs:
            token_lists = [self.inputs]
        elif sys.stdin.isatty():
            raise CommandError.user("no inputs given")
        else:
            token_lists = [_line_tokens(line, names) for line in sys.stdin]
        items = [
            item
            for tokens in token_lists
            if tokens
            for item in _resolve(tokens, names, settings, tmpdir)
        ]
        if not items:
            raise CommandError.user("no inputs given")
        if self.photo_preprocess and not all(
            issubclass(ct, PhotoContent) for ct, _ in items
        ):
            raise CommandError(
                "--photo-preprocess flag is only available for Photo content type", 2
            )

        hashers_by_type: t.Dict[t.Type[ContentType], t.List[t.Type[SignalType2]]] = {}
        for content_type, _ in items:
            if content_type not in hashers_by_type:
                hashers_by_type[content_type] = self._hashers(settings, content_type)

        if not self.photo_preprocess:
            for content_type, file in items:
                for hasher in hashers_by_type[content_type]:
                    assert issubclass(hasher, FileHasher)
                    hash_str = hasher.hash_from_file(file)
                    if hash_str:
                        print(hasher.get_name(), hash_str)
            return

        (hashers,) = {tuple(h) for h in hashers_by_type.values()}
        self._hash_preprocessed([file for _, file in items], hashers)

    def _hashers(
        self, settings: CLISettings, content_type: t.Type[ContentType]
    ) -> t.List[t.Type[SignalType2]]:
        hashers: t.List[t.Type[SignalType2]] = [
            s
            for s in settings.get_signal_types_for_content(content_type)
            if issubclass(s, FileHasher)
        ]
        if self.signal_type is not None:
            if self.signal_type not in hashers:
                raise CommandError.user(
                    f"{self.signal_type.get_name()} "
                    f"does not apply to {content_type.get_name()}"
                )
            hashers = [self.signal_type]
        if not hashers:
            raise CommandError.user(
                f"no signal type can hash {content_type.get_name()}. "
                "An extension may add one (e.g. tlsh for text)"
            )
        return hashers

    def _hash_preprocessed(
        self, files: t.List[Path], hashers: t.Sequence[t.Type[SignalType2]]
    ) -> None:
        def pre_processed_files() -> (
            t.Iterator[t.Tuple[Path, bytes, t.Union[None, RotationType], str]]
        ):
            """
            Generator that yields preprocessed files and their metadata.
            Each item is a tuple of (file path, processed bytes, rotation name, image format).
            """
            for file in files:
                image_format = file.suffix.lower().lstrip(".")
                if self.photo_preprocess == "unletterbox":
                    processed_bytes = PhotoContent.unletterbox(
                        file, self.black_threshold
                    )
                    yield file, processed_bytes, None, image_format
                elif self.photo_preprocess == "rotations":
                    with open(file, "rb") as f:
                        image_bytes = f.read()
                    rotations = PhotoContent.all_simple_rotations(image_bytes)
                    for rotation_type, processed_bytes in rotations.items():
                        yield file, processed_bytes, rotation_type, image_format

        for (
            file,
            processed_bytes,
            rotation_type,
            image_format,
        ) in pre_processed_files():
            output_extension = f".{image_format.lower()}" if image_format else ".png"
            with tempfile.NamedTemporaryFile(
                delete=not self.save_preprocess, suffix=output_extension
            ) as temp_file:
                temp_file.write(processed_bytes)
                temp_file.flush()
                temp_file_path = Path(temp_file.name)
                for hasher in hashers:
                    assert issubclass(hasher, FileHasher)
                    hash_str = hasher.hash_from_file(temp_file_path)
                    if hash_str:
                        prefix = rotation_type.name if rotation_type else ""
                        print(f"{prefix} {hasher.get_name()} {hash_str}")
                if self.save_preprocess:
                    suffix = (
                        f"_{rotation_type.name}" if rotation_type else "_unletterboxed"
                    )
                    output_path = file.with_stem(f"{file.stem}{suffix}").with_suffix(
                        output_extension
                    )
                    temp_file_path.rename(output_path)
                    print(f"Processed image saved to: {output_path}")


class _LazyTempDir:
    """
    A temporary directory, only created the first time it's needed

    Most inputs are local files, which need no temporary copies.
    """

    def __init__(self) -> None:
        self._path: t.Optional[Path] = None

    def __call__(self) -> Path:
        if self._path is None:
            self._path = Path(tempfile.mkdtemp(prefix="tx_hash_"))
        return self._path

    def cleanup(self) -> None:
        if self._path is not None:
            shutil.rmtree(self._path, ignore_errors=True)
            self._path = None


def _restore_dashdash(inputs: t.List[str]) -> t.List[str]:
    """
    Put back a "--" that argparse removed, if it did (see FlexInputAction).
    """
    if "--" in inputs or "--" not in sys.argv:
        return inputs
    after = len(sys.argv) - 1 - sys.argv[::-1].index("--")
    rest = sys.argv[after + 1 :]
    if len(rest) > len(inputs) or inputs[len(inputs) - len(rest) :] != rest:
        return inputs
    return inputs[: len(inputs) - len(rest)] + ["--"] + rest


def _line_tokens(line: str, names: t.Collection[str]) -> t.List[str]:
    """
    Turn one stdin line, "[content_type] <path, URL, or -- text>", into tokens.

    The input is the rest of the line, so it may contain spaces.
    """
    line = line.strip()
    tokens = []
    parts = line.split(None, 1)
    if len(parts) == 2 and parts[0] in names:
        tokens.append(parts[0])
        line = parts[1]
    if line == "--" or line.startswith("-- "):
        return tokens + ["--", line[2:].strip()]
    return tokens + [line] if line else tokens


def _resolve(
    tokens: t.List[str],
    names: t.Collection[str],
    settings: CLISettings,
    tmpdir: "_LazyTempDir",
) -> t.Iterator[t.Tuple[t.Type[ContentType], Path]]:
    """
    Turn "[content_type] <inputs...>" into (content type, file to hash) pairs.
    """
    content_type: t.Optional[t.Type[ContentType]] = None
    if tokens[0] in names:
        name, tokens = tokens[0], tokens[1:]
        if not tokens:
            raise CommandError.user(f"no inputs given after {name}")
        content_type = settings.get_content_type(name)
    if tokens[0] == "--":
        if content_type and issubclass(
            content_type, (PhotoContent, VideoContent, FileContent)
        ):
            raise CommandError.user(f"-- is for text, not {content_type.get_name()}")
        yield content_type or TextContent, _write_text(" ".join(tokens[1:]), tmpdir)
        return
    if content_type and issubclass(content_type, FileContent):
        content_type = None  # Detect it, as with no content type
    for token in tokens:
        if content_type is URLContent:
            yield content_type, _write_text(token, tmpdir)
            continue
        if token.startswith(("http://", "https://")):
            path = _download(token, tmpdir)
        else:
            path = Path(token)
            if not is_file(path):
                raise CommandError.user(f"no such file {token}")
        if content_type is not None:
            yield content_type, path
            continue
        try:
            yield FileContent.map_to_content_type(path), path
        except ValueError as e:
            raise CommandError.user(
                f"{token}: {e}. Give a content type, e.g. 'tx hash photo {token}'"
            )


def _write_text(text: str, tmpdir: "_LazyTempDir") -> Path:
    with tempfile.NamedTemporaryFile(
        "w", dir=tmpdir(), suffix=".txt", delete=False
    ) as f:
        f.write(text)
    return Path(f.name)


def _download(url: str, tmpdir: "_LazyTempDir") -> Path:
    """
    Download a URL, keeping the extension from the URL, else from its Content-Type
    """
    try:
        resp = requests.get(url, allow_redirects=True, timeout=60)
        resp.raise_for_status()
    except requests.RequestException as e:
        raise CommandError.external_dependency(f"couldn't download {url}: {e}")
    mime = resp.headers.get("Content-Type", "").split(";")[0].strip()
    suffix = PurePosixPath(urlparse(url).path).suffix
    suffix = suffix or mimetypes.guess_extension(mime) or ""
    with tempfile.NamedTemporaryFile(
        "wb", dir=tmpdir(), suffix=suffix, delete=False
    ) as f:
        f.write(resp.content)
    return Path(f.name)
