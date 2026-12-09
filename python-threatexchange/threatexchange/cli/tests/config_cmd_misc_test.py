# Copyright (c) Meta Platforms, Inc. and affiliates.

import errno
import os
from unittest.mock import Mock, patch

import pytest
from threatexchange.cli import config_cmd
from threatexchange.cli.tests.e2e_test_helper import (
    ThreatExchangeCLIE2eHelper,
    te_cli,
)
from threatexchange.exchanges.clients.fb_threatexchange.api import ThreatExchangeAPI
from threatexchange.exchanges.clients.fb_threatexchange.api_representations import (
    ThreatPrivacyGroup,
)
from threatexchange.exchanges.clients.ncmec.hash_api import NCMECEnvironment


@pytest.fixture
def cli(
    te_cli: ThreatExchangeCLIE2eHelper,
) -> ThreatExchangeCLIE2eHelper:
    te_cli.COMMON_CALL_ARGS = ("config",)
    return te_cli


def test_config_signal(cli: ThreatExchangeCLIE2eHelper) -> None:
    expected = [
        "pdq threatexchange.signal_type.pdq.signal.PdqSignal",
        "raw_text threatexchange.signal_type.raw_text.RawTextSignal",
        "trend_query threatexchange.signal_type.trend_query.TrendQuerySignal",
        "url threatexchange.signal_type.url.URLSignal",
        "url_md5 threatexchange.signal_type.url_md5.UrlMD5Signal",
        "video_md5 threatexchange.signal_type.md5.VideoMD5Signal",
        "video_sha256 threatexchange.signal_type.sha256.VideoSHA256Signal",
    ]
    cli.assert_cli_output(["signal"], expected)
    cli.assert_cli_output(["signal", "list"], expected)


def test_config_content(cli: ThreatExchangeCLIE2eHelper) -> None:
    expected = [
        "file threatexchange.content_type.file.FileContent",
        "photo threatexchange.content_type.photo.PhotoContent",
        "text threatexchange.content_type.text.TextContent",
        "url threatexchange.content_type.url.URLContent",
        "video threatexchange.content_type.video.VideoContent",
    ]
    cli.assert_cli_output(["content"], expected)
    cli.assert_cli_output(["content", "list"], expected)


_COLLAB_DESCRIPTION = (
    "A long description that exceeds the conventional eighty-column terminal width "
    "and must still be printed in full when redirected."
)


@pytest.mark.parametrize(
    ("width", "expected"),
    [
        (None, f"123 Sample - {_COLLAB_DESCRIPTION}\n"),
        (24, "123 Sample - A long d...\n"),
    ],
    ids=["redirected", "terminal"],
)
def test_list_available_collabs(cli, width, expected):
    api = Mock(spec=ThreatExchangeAPI)
    api.get_threat_privacy_groups_member.return_value = [
        ThreatPrivacyGroup.from_graph_api_dict(
            {
                "id": 123,
                "name": "Sample",
                "description": _COLLAB_DESCRIPTION,
                "members_can_see": True,
                "members_can_use": True,
                "threat_updates_enabled": True,
                "last_updated": "2026-01-01T00:00:00+00:00",
            }
        )
    ]
    api.get_threat_privacy_groups_owner.return_value = []

    terminal_size = Mock(
        return_value=os.terminal_size((width, 24)) if width is not None else None,
        side_effect=OSError(errno.ENOTTY, "Not a terminal") if width is None else None,
    )
    with (
        patch.object(
            config_cmd.ConfigThreatExchangeAPICommand, "get_te_api", return_value=api
        ),
        patch.object(config_cmd, "os", Mock(wraps=os, get_terminal_size=terminal_size)),
    ):
        assert (
            cli.cli_call("api", "fb_threatexchange", "--list-available-collabs")
            == expected
        )
