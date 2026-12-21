#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL content type.
"""

import typing as t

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

    An instance holds the URL itself, not what it points to. Unlike the
    examples, it needs its http:// or https:// scheme.
    """

    @classmethod
    def fromStr(cls, value: str) -> t.Self:
        """
        Strip surrounding whitespace and require a well-formed http(s) URL.

        The URL is otherwise kept as given, because URL signals match exactly.
        """
        value = value.strip()
        # requests only validates http(s) URLs, and escapes whitespace instead
        # of rejecting it, even in the host
        if not value.lower().startswith(("http://", "https://")):
            raise ValueError(f"URL must start with http:// or https://: {value!r}")
        if any(c.isspace() for c in value):
            raise ValueError(f"URL must not contain whitespace: {value!r}")
        # Raises a ValueError for a bad host or port. Nothing is sent.
        requests.PreparedRequest().prepare_url(value, None)
        return cls(value)
