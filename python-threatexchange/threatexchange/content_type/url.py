#!/usr/bin/env python
# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Wrapper around the URL content type.
"""

import typing as t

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

    An instance holds the URL itself, not what it points to. The scheme is
    optional, as in the examples.
    """

    @classmethod
    def fromStr(cls, value: str) -> t.Self:
        """
        Strip surrounding whitespace and require a non-empty result.

        This is the same check as URLSignal.fromStr(), so that any URL that can
        be a signal can also be content.
        """
        value = value.strip()
        if not value:
            raise ValueError("URL must not be empty")
        return cls(value)
