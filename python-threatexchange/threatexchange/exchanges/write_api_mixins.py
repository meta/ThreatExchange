# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
These contain small mixins that enable write features on SignalExchangeAPI

While it would be possible to make all these extensions of SignalExchangeAPI,
we're just about at the limit of understandable complexity for the typing on
SignalExchangeAPI, and so moving these into mixins might allow us to simplify
the logic a bit.

An API can do a kind of write only if it inherits the mixin for it: check with
issubclass() or isinstance(). The methods are abstract, so nothing raises
NotImplementedError to mean "unsupported".

A client from for_collab() is bound to its collaboration, so the methods
don't take one.

The methods raise on failure (any exception), and must be safe to retry: where
the API allows it, a retry after an unclear failure shouldn't share twice.

Example
  class MyApiWithWrites(
    SignalExchangeAPI[
        MyCollabConfig,
        MyCheckpoint,
        MySignalMetadata,
        str,
        MyUpdateRecordValue,
    ],
    ExchangeWithMatchedOnPlatform[str, MyUpdateRecordValue],
    ExchangeWithReviewFeedback[str, MyUpdateRecordValue],
    ExchangeWithUpload[str],
    ):
      pass

  # Inside py-tx reflection
  if isinstance(exchange, ExchangeWithMatchedOnPlatform):
    exchange.submit_matched(ExchangeRecordRef(key, value, [PdqSignal]))


@see SignalExchangeAPI
"""

import abc
from dataclasses import dataclass
from enum import Enum
import typing as t

from threatexchange.exchanges import fetch_state
from threatexchange.signal_type.signal_base import SignalType

TReviewResult = t.Literal[
    fetch_state.SignalOpinionCategory.POSITIVE_CLASS,
    fetch_state.SignalOpinionCategory.NEGATIVE_CLASS,
]


@dataclass(frozen=True)
class ExchangeRecordRef(
    t.Generic[fetch_state.TUpdateRecordKey, fetch_state.TUpdateRecordValue]
):
    """
    A fetched record that our content matched.

    It carries more than the key, because some APIs can't act on the key
    alone. For example, ThreatExchange keys records by indicator, and reacts
    to descriptors whose ids are only in the stored value.
    """

    # As fetch_iter() returned it
    key: fetch_state.TUpdateRecordKey
    # The stored record, as last fetched
    value: fetch_state.TUpdateRecordValue
    # The signal types our content matched it on. Some APIs need them (NCMEC
    # gives feedback per fingerprint type).
    matched_signal_types: t.Sequence[t.Type[SignalType]]


class ExchangeWithMatchedOnPlatform(
    t.Generic[fetch_state.TUpdateRecordKey, fetch_state.TUpdateRecordValue],
    abc.ABC,
):
    """
    Mixin for an exchange that supports recording you have successfully made a match

    This can be useful for automatically cerifying that your matching pipeline is
    functioning, or to allow insights on platform spread.
    """

    @abc.abstractmethod
    def submit_matched(
        self,
        # The record that we matched
        record: ExchangeRecordRef[
            fetch_state.TUpdateRecordKey, fetch_state.TUpdateRecordValue
        ],
    ) -> None:
        """
        Report that you matched this signal to content on your platform.

        This doesn't have any indication of whether this content is harmful,
        but this can help certify that your matching implementation is
        functional, and help other platforms track platform-to-platform
        spread.
        """


class ExchangeWithReviewFeedback(
    t.Generic[fetch_state.TUpdateRecordKey, fetch_state.TUpdateRecordValue],
    abc.ABC,
):
    """
    Mixin for exchanges that supports recording the results of a manual review.

    This can help other platforms stack rank potential matches for review to
    prioritize the ones that seem to work well accross multiple platforms.
    """

    @abc.abstractmethod
    def submit_review_feedback(
        self,
        # The record that we're sharing feedback on
        record: ExchangeRecordRef[
            fetch_state.TUpdateRecordKey, fetch_state.TUpdateRecordValue
        ],
        # Whether the review of matched content corresponded to material the
        # exchange aims to find. Usually this corresponds to harmful content
        review_result: TReviewResult,
        # Someday, we might also support tags, since StopNCII supports it
        # tags: t.Optional[t.Set[str]] = None
    ) -> None:
        """
        Report what a manual review of content matching this record found.

        POSITIVE_CLASS means the content is what the exchange aims to find,
        and NEGATIVE_CLASS means it isn't (for example, a false positive).
        """


class UploadOutcome(Enum):
    """What submit_opinion() did. All of these are final: don't retry them."""

    UPLOADED = "uploaded"
    # Not uploaded: this collaboration's configuration doesn't allow it
    UNSUPPORTED_BY_CONFIG = "unsupported_by_config"
    # Not uploaded: the API, or our implementation of it, can't take it
    UNSUPPORTED_BY_API = "unsupported_by_api"


@dataclass(frozen=True)
class UploadResult(t.Generic[fetch_state.TUpdateRecordKey]):
    outcome: UploadOutcome
    # If uploaded, and the exchange can tell: the key of the record that
    # fetch_iter() will return for the upload
    key: t.Optional[fetch_state.TUpdateRecordKey] = None


class ExchangeWithUpload(t.Generic[fetch_state.TUpdateRecordKey], abc.ABC):
    """
    Mixin for exchanges that supports uploading new opinions to the exchange
    """

    @abc.abstractmethod
    def submit_opinion(
        self,
        # The SignalType we are uploading
        s_type: t.Type[SignalType],
        # The signal value we are uploading
        signal: str,
        # The opinion we are sharing
        opinion: fetch_state.SignalOpinion,
    ) -> UploadResult[fetch_state.TUpdateRecordKey]:
        """
        Weigh in on a signal for this collaboration.

        If the exchange doesn't take this signal type or opinion, return an
        unsupported outcome rather than raise. Raising means the upload
        failed, and might work if it's retried.

        Most implementations will want a full replacement specialization, but this
        allows a common interface for all uploads for the simplest usecases.
        """
