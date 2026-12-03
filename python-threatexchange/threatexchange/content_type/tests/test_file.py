# Copyright (c) Meta Platforms, Inc. and affiliates.

import logging
from pathlib import Path

from PIL import Image, UnidentifiedImageError
import pytest

from threatexchange.content_type.file import FileContent
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.video import VideoContent


@pytest.mark.parametrize("animated", [False, True])
def test_gif_routing_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, animated: bool
) -> None:
    path = tmp_path / "input.GIF"
    with Image.new("RGB", (2, 2), "red") as first:
        if animated:
            with Image.new("RGB", (2, 2), "green") as second:
                first.save(path, save_all=True, append_images=[second])
        else:
            first.save(path)

    expected_type = VideoContent if animated else PhotoContent
    caplog.set_level(logging.INFO, logger=FileContent.__module__)
    assert FileContent.map_to_content_type(path) is expected_type
    assert caplog.messages == [
        f"Processing file: {path}",
        "Detected file extension: .gif",
        "File is an animated GIF." if animated else "File is a static GIF.",
        f"Content type set to: {expected_type.__name__}",
    ]


def test_invalid_gif_preserves_cause(tmp_path: Path) -> None:
    path = tmp_path / "invalid.gif"
    path.write_bytes(b"not an image")

    with pytest.raises(ValueError) as error:
        FileContent.map_to_content_type(path)

    cause = error.value.__cause__
    assert isinstance(cause, UnidentifiedImageError)
    assert str(error.value) == f"Error processing GIF: {cause}"
