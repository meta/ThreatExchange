# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Tests for the HMA classifier, with HMA's HTTP API mocked."""

import hashlib
import json
from pathlib import Path
import typing as t
from unittest.mock import Mock

from PIL import Image
import pytest
import requests

from threatexchange.classifier.hma import (
    HMAClassifier,
    HMAClassifierError,
    HMAMatch,
    HMAMatchInfo,
)
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.text import TextContent
from threatexchange.content_type.video import VideoContent


def _response(
    body: t.Any = None, status_code: int = 200, reason: str = "OK"
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.reason = reason
    if body is not None:
        resp._content = json.dumps(body).encode()
    else:
        resp._content = b"<html>not json</html>"
    return resp


@pytest.fixture
def post(monkeypatch: pytest.MonkeyPatch) -> Mock:
    mock = Mock(return_value=_response({}))
    monkeypatch.setattr(requests, "post", mock)
    return mock


@pytest.fixture
def photo(tmp_path: Path) -> PhotoContent:
    path = tmp_path / "photo.png"
    Image.new("RGB", (4, 4)).save(path)
    return PhotoContent.fromPath(path)


@pytest.fixture
def no_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """No TX_HMA_URL, and a home directory without ~/.tx_hma_url"""
    monkeypatch.delenv(HMAClassifier.ENV_VAR, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


def test_url_settings(monkeypatch: pytest.MonkeyPatch, no_config: Path) -> None:
    assert HMAClassifier.get_with_default_settings().url == "http://localhost:5000"

    (no_config / ".tx_hma_url").write_text("http://from-file:5100/\n")
    assert HMAClassifier.get_with_default_settings().url == "http://from-file:5100"

    monkeypatch.setenv(HMAClassifier.ENV_VAR, "http://from-env:1234")
    assert HMAClassifier.get_with_default_settings().url == "http://from-env:1234"


def test_upload(post: Mock, photo: PhotoContent, tmp_path: Path) -> None:
    HMAClassifier("http://hma:5100/").classify(photo)

    post.assert_called_once()
    (url,), kwargs = post.call_args
    assert url == "http://hma:5100/m/lookup"
    data = photo.path.read_bytes()
    assert kwargs["files"] == {"photo": ("photo.png", data)}
    assert kwargs["params"] == {"seed": hashlib.sha256(data).hexdigest()}

    video_path = tmp_path / "clip.mp4"
    video_path.write_bytes(b"not really a video")
    HMAClassifier().classify(VideoContent.fromPath(video_path))
    assert set(post.call_args.kwargs["files"]) == {"video"}


def test_rejects_other_content(post: Mock) -> None:
    with pytest.raises(ValueError, match="text"):
        HMAClassifier().classify(TextContent.fromStr("hello"))
    post.assert_not_called()


def test_merges_signal_types(post: Mock, photo: PhotoContent) -> None:
    post.return_value = _response(
        {
            "pdq": {
                "BANK_A": [{"bank_content_id": 1, "distance": "0"}],
                "BANK_B": [
                    {"bank_content_id": 2, "distance": "4"},
                    {"bank_content_id": 3, "distance": "10"},
                ],
                "EMPTY": [],
            },
            "video_md5": {"BANK_B": [{"bank_content_id": 4, "distance": "-"}]},
            "unknown_to_the_cli": {},
        }
    )
    result = HMAClassifier().classify(photo)

    assert result.labels == {
        "BANK_A": HMAMatchInfo(True, [HMAMatch(1, "pdq", "0")]),
        "BANK_B": HMAMatchInfo(
            True,
            [
                HMAMatch(2, "pdq", "4"),
                HMAMatch(3, "pdq", "10"),
                HMAMatch(4, "video_md5", "-"),
            ],
        ),
    }
    assert result.labels["BANK_A"].weight_str() == "pdq:0"
    assert result.labels["BANK_B"].weight_str() == "pdq:4/video_md5"
    assert str(result) == "BANK_A(pdq:0),BANK_B(pdq:4/video_md5)"


def test_no_matches(post: Mock, photo: PhotoContent) -> None:
    post.return_value = _response({"pdq": {}})
    result = HMAClassifier().classify(photo)
    assert result.labels == {}
    assert not result.has_match


@pytest.mark.parametrize(
    ("side_effect", "message"),
    [
        (requests.ConnectionError("refused"), "localhost:5100.*TX_HMA_URL"),
        (requests.Timeout("slow"), "didn't answer within 30s"),
        (_response({"message": "nope"}, 403, "FORBIDDEN"), "ROLE_HASHER"),
        (_response({"message": "index not ready"}, 503), "503: index not ready"),
        (_response(None, 500, "INTERNAL SERVER ERROR"), "500: INTERNAL SERVER"),
        (_response(None), "didn't return JSON"),
        (_response(["a", "list"]), "Unexpected response"),
    ],
)
def test_errors(
    post: Mock, photo: PhotoContent, side_effect: t.Any, message: str
) -> None:
    if isinstance(side_effect, requests.Response):
        post.return_value = side_effect
    else:
        post.side_effect = side_effect
    with pytest.raises(HMAClassifierError, match=message):
        HMAClassifier().classify(photo)


def test_cli(
    te_cli: ThreatExchangeCLIE2eHelper,
    post: Mock,
    photo: PhotoContent,
    monkeypatch: pytest.MonkeyPatch,
    no_config: Path,
) -> None:
    # Off by default
    assert "hma" not in te_cli.cli_call("classify", str(photo.path))
    post.assert_not_called()

    te_cli.cli_call("config", "classifier", "edit", "hma", "--enable")
    monkeypatch.setenv(HMAClassifier.ENV_VAR, "http://hma.example:5100")
    post.return_value = _response(
        {"pdq": {"MY_BANK": [{"bank_content_id": 1, "distance": "2"}]}}
    )
    assert te_cli.cli_call("classify", "-c", "hma", str(photo.path)) == (
        f"{photo.path}\n  hma  MY_BANK(pdq:2)\n"
    )
    assert post.call_args.args == ("http://hma.example:5100/m/lookup",)
