#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL content type.
"""

import re
import typing as t
from urllib.parse import urlsplit

import requests

from .content_base import StrBackedContent


class URLContent(StrBackedContent):
    """
    URLs are often used to point specific files and specific locations online.
    While a change in protocol/scheme is not necessarily significant to the location
    arrived at, the sub domains, domain and top level domains certainly are.
    Parameters are used differently depending on the service and so should be
    considered when hashing.

    So we first check that the protocol (including ':' but not '//' ) is removed
    (if not we remove it) and then simply MD5 hash remainder of the URL.

    URLs as per RFC 1738 [https://datatracker.ietf.org/doc/html/rfc1738] minus the
    scheme and following '//'

    Examples include:
    * www.facebook.com
    * drive.google.com/drive/u/0/folders/
    * discord.com/channels/32446207065914408/861844645281323795
    * twitter.com/userabc/status/1452649689363451231217/?lang=fr

    An instance holds the URL as it was given, not what it points to. The
    scheme is optional, as in the examples. Compare URLs with normalized().
    """

    @classmethod
    def fromStr(cls, value: str) -> t.Self:
        """Strip surrounding whitespace and require a well-formed http(s) URL."""
        url = cls(value.strip())
        url.normalized()  # Raises if it isn't valid
        return url

    def normalized(self) -> str:
        """
        The form to compare URLs by, which isn't a URL to open.

        It's the same for google.com, www.google.com and https://google.com/.
        It ignores the scheme, a leading www., the case of the host, a
        trailing dot on the host, port 80 or 443, a trailing slash and
        the #fragment. UrlMD5Signal hashes a different form,
        common.normalize_url(), which exchanges rely on.

        Raises ValueError if the value isn't an http(s) URL.
        """
        value = self.value
        # requests only validates http(s) URLs, and escapes whitespace instead
        # of rejecting it, even in the host
        if any(c.isspace() for c in value):
            raise ValueError(f"URL must not contain whitespace: {value!r}")
        if _NO_SCHEME.match(value):
            value = f"https://{value}"
        elif not value.lower().startswith(("http://", "https://")):
            raise ValueError(f"Not an http(s) URL: {value!r}")
        request = requests.PreparedRequest()
        # Raises a ValueError for a bad host or port. Nothing is sent.
        request.prepare_url(value, None)
        url = urlsplit(request.url or "")
        # Handle www. and the trailing dot on the host itself, not on
        # the whole netloc: userinfo in front of the host is kept as
        # given, and example.com. is the same host as example.com
        userinfo, at, hostport = url.netloc.rpartition("@")
        prefix = f"{userinfo}@" if at else ""
        host, colon, port = hostport.rpartition(":")
        if not colon or not port.isdigit():
            host, port = hostport, ""
        if host.endswith("."):
            host = host[:-1]
        # But www.com is a domain of its own
        host = re.sub(r"^www\.(?=.*\.)", "", host)
        if port and port not in ("80", "443"):
            host = f"{host}:{port}"
        query = f"?{url.query}" if url.query else ""
        return f"{prefix}{host}{url.path.rstrip('/')}{query}"


# A host, and maybe a port. It needs a dot, and only digits after a colon, so
# that mailto:a@google.com, a@google.com and tel:911 aren't read as hosts.
_NO_SCHEME = re.compile(
    r"(localhost|[^/?#@:]+\.[^/?#@:]+)(:\d+)?(?=[/?#]|$)", re.IGNORECASE
)
