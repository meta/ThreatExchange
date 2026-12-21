# Copyright (c) Meta Platforms, Inc. and affiliates.

from io import StringIO
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest
import requests

from threatexchange.classifier.classifier import (
    ClassificationInfo,
    ClassificationResult,
    Classifier,
)
from threatexchange.cli.classify_cmd import ClassifyTextCommand
from threatexchange.cli.exceptions import CommandError
from threatexchange.cli.tests.e2e_test_helper import ThreatExchangeCLIE2eHelper, te_cli
from threatexchange.content_type.content_base import ContentType
from threatexchange.content_type.text import TextContent


class _LocalTextClassifier(Classifier):
    @classmethod
    def get_content_types(cls) -> list[type[ContentType]]:
        return [TextContent]

    def classify(
        self, content: ContentType
    ) -> ClassificationResult[ClassificationInfo]:
        assert isinstance(content, TextContent)
        return ClassificationResult(
            {
                "starts_with_hello": ClassificationInfo(
                    content.value.startswith("hello")
                ),
                "has_digit": ClassificationInfo(
                    any(c.isdigit() for c in content.value)
                ),
            }
        )


def test_text_classifier_without_scores(
    te_cli: ThreatExchangeCLIE2eHelper, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(
        ClassifyTextCommand, "_make_classifier", lambda self: _LocalTextClassifier()
    )

    assert te_cli.cli_call("classify", "text", "hello world").split() == [
        "starts_with_hello",
        "FLAGGED",
    ]
    assert te_cli.cli_call("classify", "text", "--show-all", "hello world").split() == [
        "has_digit",
        "starts_with_hello",
        "FLAGGED",
    ]
    assert te_cli.cli_call("classify", "text", "no match") == "None\n"


@pytest.mark.parametrize("input_mode", ["literal", "file", "stdin"])
def test_openai_text_cli(
    te_cli: ThreatExchangeCLIE2eHelper,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    input_mode: str,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-test-key")
    text = "hello world\n"
    options: tuple[str, ...] = ()
    expected_model = "omni-moderation-latest"
    if input_mode == "stdin":
        monkeypatch.setattr(sys, "stdin", StringIO(text))
        arg = "-"
    elif input_mode == "file":
        path = tmp_path / "input.txt"
        path.write_text(text)
        arg = str(path)
        expected_model = "test-model"
        options = ("--mod-api", "-m", expected_model)
    else:
        arg = text

    response = Mock()
    response.json.return_value = {
        "results": [
            {
                "categories": {"hate": True, "harassment": True},
                "category_scores": {"hate": 0.85, "harassment": 0.0072},
            }
        ]
    }
    post = Mock(return_value=response)
    monkeypatch.setattr(requests, "post", post)

    assert te_cli.cli_call("classify", "text", *options, arg) == (
        "  harassment   0.72%  FLAGGED\n" "  hate        85.00%  FLAGGED\n"
    )
    post.assert_called_once()
    assert post.call_args.kwargs["json"] == {"input": text, "model": expected_model}


def test_openai_text_errors(
    te_cli: ThreatExchangeCLIE2eHelper, monkeypatch: pytest.MonkeyPatch
) -> None:
    post = Mock(side_effect=requests.ConnectionError("test failure"))
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    te_cli.assert_cli_usage_error(
        ["classify", "text", "hello world"], "Set OPENAI_API_KEY environment variable"
    )
    post.assert_not_called()

    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-test-key")
    with pytest.raises(CommandError, match="^API error: test failure$") as exc:
        te_cli.cli_call("classify", "text", "hello world")
    assert exc.value.returncode == 3


@pytest.mark.parametrize(
    ("subcommand", "args"),
    [("image", ("image.png",)), ("hybrid", ("image.png", "text"))],
)
def test_unimplemented_classify_modes(
    te_cli: ThreatExchangeCLIE2eHelper, subcommand: str, args: tuple[str, ...]
) -> None:
    te_cli.assert_cli_usage_error(
        ["classify", subcommand, *args],
        f"{subcommand.title()} classification is not implemented yet",
    )
