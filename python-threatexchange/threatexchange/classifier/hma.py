# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Classify content by looking it up in a running HMA instance.

HMA (Hasher-Matcher-Actioner, also called OpenMediaMatch) hashes the uploaded
file with its own signal types, and returns the banks with matching content.
The labels are those bank names.

HMA applies its own content-enabled and bank-ratio checks. It doesn't know
about the CLI's ignore banks, so nothing is suppressed here: the result is
HMA's raw answer.
"""

from dataclasses import dataclass, field
import hashlib
import os
import pathlib
import typing as t

import requests

from threatexchange.classifier.classifier import (
    ClassificationInfo,
    ClassificationResult,
    Classifier,
)
from threatexchange.content_type.content_base import ContentType, FileBackedContent
from threatexchange.content_type.photo import PhotoContent
from threatexchange.content_type.video import VideoContent
from threatexchange.signal_type.index import NO_DISTANCE_STR


class HMAClassifierError(Exception):
    """A lookup in HMA failed, with a message to show the user."""


@dataclass(frozen=True)
class HMAMatch:
    """One bank content that HMA matched, on one of its signal types."""

    bank_content_id: int
    # HMA's names, which may include signal types that this library lacks
    signal_type: str
    # As HMA formats it, with SignalSimilarityInfo.pretty_str()
    distance: str


@dataclass
class HMAMatchInfo(ClassificationInfo):
    """The matches in one HMA bank."""

    matches: t.List[HMAMatch] = field(default_factory=list)

    def weight_str(self) -> str:
        """
        The signal types that matched, with the first distance HMA gave
        for each, such as "pdq:2/video_md5".

        HMA sends distances as strings, so they can't be compared here.
        """
        first: t.Dict[str, str] = {}
        for match in self.matches:
            first.setdefault(match.signal_type, match.distance)
        return "/".join(
            name if distance == NO_DISTANCE_STR else f"{name}:{distance}"
            for name, distance in first.items()
        )


class HMAClassifier(Classifier):
    """
    Labels content with the names of the HMA banks it matches.

    Uploads the file to HMA's /m/lookup endpoint, so HMA needs the hasher
    role. Only banks that match are in the result: there are no negative
    labels.
    """

    ENV_VAR: t.ClassVar[str] = "TX_HMA_URL"
    FILE_NAME: t.ClassVar[str] = "~/.tx_hma_url"
    # `flask run` in the HMA devcontainer
    DEFAULT_URL: t.ClassVar[str] = "http://localhost:5000"
    # `docker compose up`, mentioned in connection errors
    DOCKER_COMPOSE_URL: t.ClassVar[str] = "http://localhost:5100"
    DEFAULT_TIMEOUT: t.ClassVar[float] = 30.0

    def __init__(self, url: str = DEFAULT_URL, timeout: float = DEFAULT_TIMEOUT):
        self.url = url.rstrip("/")
        self.timeout = timeout

    @classmethod
    def get_name(cls) -> str:
        return "hma"

    @classmethod
    def get_content_types(cls) -> t.List[t.Type[ContentType]]:
        return [PhotoContent, VideoContent]

    @classmethod
    def get_with_default_settings(cls) -> "HMAClassifier":
        """
        Use the URL from TX_HMA_URL, else from ~/.tx_hma_url, else
        HMA's dev server on localhost.
        """
        url = os.environ.get(cls.ENV_VAR, "").strip()
        if not url:
            path = pathlib.Path(cls.FILE_NAME).expanduser()
            if path.is_file():
                url = path.read_text().strip()
        return cls(url=url or cls.DEFAULT_URL)

    def classify(self, content: ContentType) -> ClassificationResult[HMAMatchInfo]:
        if not isinstance(content, (PhotoContent, VideoContent)):
            raise ValueError(f"Unsupported content type: {content.get_name()}")
        assert isinstance(content, FileBackedContent)
        data = content.path.read_bytes()
        response = self._post_lookup(
            content.get_name(),
            content.path.name,
            data,
            # The same file always gets the same coin flip on bank ratios
            seed=hashlib.sha256(data).hexdigest(),
        )
        return self._parse_response(response)

    def _post_lookup(
        self, field_name: str, file_name: str, data: bytes, seed: str
    ) -> t.Dict[str, t.Any]:
        endpoint = f"{self.url}/m/lookup"
        try:
            resp = requests.post(
                endpoint,
                params={"seed": seed},
                files={field_name: (file_name, data)},
                timeout=self.timeout,
            )
        except requests.ConnectionError as e:
            raise HMAClassifierError(
                f"Couldn't connect to HMA at {self.url}. Is it running? "
                f"With `docker compose up`, HMA is at {self.DOCKER_COMPOSE_URL}. "
                f"Set the URL with the {self.ENV_VAR} environment variable, "
                f"or in {self.FILE_NAME}"
            ) from e
        except requests.Timeout as e:
            raise HMAClassifierError(
                f"HMA at {self.url} didn't answer within {self.timeout:g}s"
            ) from e
        if resp.status_code == 403:
            raise HMAClassifierError(
                f"HMA at {self.url} refused the lookup (403). "
                "It needs the hasher role: set ROLE_HASHER = True in its config"
            )
        if not resp.ok:
            raise HMAClassifierError(
                f"HMA lookup failed with HTTP {resp.status_code}: "
                f"{_error_message(resp)}"
            )
        try:
            body = resp.json()
        except ValueError as e:
            raise HMAClassifierError(
                f"HMA at {self.url} didn't return JSON. Is that the right URL?"
            ) from e
        if not isinstance(body, dict):
            raise HMAClassifierError(f"Unexpected response from HMA: {body!r}")
        return body

    @staticmethod
    def _parse_response(
        body: t.Mapping[str, t.Any],
    ) -> ClassificationResult[HMAMatchInfo]:
        """
        Merge HMA's {signal_type: {bank: [match, ...]}} into one result per
        bank.
        """
        labels: t.Dict[str, HMAMatchInfo] = {}
        for signal_type, by_bank in sorted(body.items()):
            for bank, matches in sorted(by_bank.items()):
                if not matches:
                    continue
                info = labels.setdefault(bank, HMAMatchInfo(is_match=True))
                info.matches.extend(
                    HMAMatch(
                        bank_content_id=int(m["bank_content_id"]),
                        signal_type=signal_type,
                        distance=str(m["distance"]),
                    )
                    for m in matches
                )
        return ClassificationResult(labels)


def _error_message(resp: requests.Response) -> str:
    """HMA's error message, which flask puts in an HTML page or JSON."""
    try:
        body = resp.json()
    except ValueError:
        return resp.reason or "(no message)"
    if isinstance(body, dict) and "message" in body:
        return str(body["message"])
    return str(body)
