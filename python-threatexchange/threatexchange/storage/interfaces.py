# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Common interface for persisting pytx configuration and concepts.

Most of the individual components of pytx are find to use piecemeal, and
the full interface covers the most complex and complete useage. A usecase
with one collection of hashes using one algorithm might be better off
hardcoding those things rather than fully implementing the interface.

# Migration Notes
There's an earlier attempt at these interfaces used for CLI at
<@Mackay-Fisher add the right pointer to the CLI storage>.
During the development of Hasher-Matcher-Actioner 2.0
(github.com/meta/ThreatExchange/tree/main/hasher-matcher-actioner/)
we realized that the original attempt at this wouldn't meet the needs
of that code and wrote a new interface.

As of 12/2024, we are now migrating that interface from HMA into pytx
proper as part of a migration to dbm
(github.com/meta/ThreatExchange/issues/1687). The general approach is:
1. Copy the interface unchanged from HMA to pytx
2. Release a new version of pytx
3. Delete the copy in HMA and update all references to the pytx version

In parallel, we intend to slowly migrate the CLI storage components to
follow the same interface.
"""

import abc
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from os import getpid
from random import Random
import uuid
import time
from types import TracebackType
import typing as t


from threatexchange.classifier.classifier import Classifier
from threatexchange.content_type.content_base import ContentType
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.signal_type.index import SignalTypeIndex
from threatexchange.exchanges import auth
from threatexchange.exchanges.fetch_state import (
    CollaborationConfigBase,
    FetchCheckpointBase,
    FetchedSignalMetadata,
    SignalOpinionCategory,
    TUpdateRecordKey,
)
from threatexchange.exchanges.signal_exchange_api import (
    TSignalExchangeAPI,
    TSignalExchangeAPICls,
)
from threatexchange.utils import dataclass_json


@dataclass
class SignalTypeConfig:
    """
    Holder for SignalType configuration
    """

    # Signal types that are not enabled should not be used in hashing/matching
    enabled_ratio: float
    signal_type: t.Type[SignalType]

    @property
    def enabled(self) -> bool:
        """
        Whether this type is used at all, which is at any ratio above 0.0.

        See enabled_for_signal() for whether it's used for a given signal.
        """
        return self.enabled_ratio > 0.0

    def enabled_for_signal(self, signal_str: str) -> bool:
        """
        Whether to match this signal, given what its index is queried with.

        A ratio of 0.0 is always off and 1.0 is always on. In between, it's a
        coin flip seeded by the signal, so the same signal always gets the
        same answer.
        """
        if self.enabled_ratio >= 1.0:
            return True  # The usual case, so skip the cost of seeding
        # The prefix makes this draw independent of the one for the ratios of
        # banks, which SignalTypeMatchClassifier seeds with names and signals
        seed = f"enabled_ratio {self.signal_type.get_name()} {signal_str}"
        # random() is in [0, 1)
        return Random(seed).random() < self.enabled_ratio


class ISignalTypeConfigStore(metaclass=abc.ABCMeta):
    """Interface for accessing SignalType configuration"""

    @abc.abstractmethod
    def get_signal_type_configs(self) -> t.Mapping[str, SignalTypeConfig]:
        """Return all installed signal types."""

    @abc.abstractmethod
    def _create_or_update_signal_type_override(
        self, signal_type: str, enabled_ratio: float
    ) -> None:
        """Create or update database entry for a signal type, setting a new value."""

    @t.final
    def create_or_update_signal_type_override(
        self, signal_type: str, enabled_ratio: float
    ) -> None:
        """Update enabled ratio of an installed signal type."""
        installed_signal_types = self.get_signal_type_configs()
        if signal_type not in installed_signal_types:
            raise ValueError(f"Unknown signal type {signal_type}")
        if not (0.0 <= enabled_ratio <= 1.0):
            raise ValueError(
                f"Invalid enabled ratio {enabled_ratio}. Must be in the range 0.0-1.0 inclusive."
            )
        self._create_or_update_signal_type_override(signal_type, enabled_ratio)

    @t.final
    def get_enabled_signal_types(self) -> t.Mapping[str, t.Type[SignalType]]:
        """Helper shortcut for getting only enabled SignalTypes"""
        return {
            k: v.signal_type
            for k, v in self.get_signal_type_configs().items()
            if v.enabled
        }

    @t.final
    def get_enabled_signal_types_for_content_type(
        self, content_type: t.Type[ContentType]
    ) -> t.Mapping[str, t.Type[SignalType]]:
        """Helper shortcut for getting enabled types for a piece of content"""
        return {
            k: v.signal_type
            for k, v in self.get_signal_type_configs().items()
            if v.enabled and content_type in v.signal_type.get_content_types()
        }


@dataclass(frozen=True)
class ClassifierTypeConfig:
    """Configuration for an installed classifier type."""

    enabled_ratio: float
    classifier_type: t.Type[Classifier]

    def __post_init__(self) -> None:
        if not 0.0 <= self.enabled_ratio <= 1.0:
            raise ValueError("Classifier enabled ratio must be between 0.0 and 1.0")


class IClassifierTypeConfigStore(metaclass=abc.ABCMeta):
    """Standalone interface for accessing classifier type configuration."""

    @abc.abstractmethod
    def get_classifier_type_configs(self) -> t.Mapping[str, ClassifierTypeConfig]:
        """Return the configurations of all installed classifier types by name."""

    @t.final
    def get_enabled_classifier_types(
        self, seed: int | None = None
    ) -> t.Mapping[str, t.Type[Classifier]]:
        """
        Return enabled classifier classes for a seed.

        If the seed is omitted or None, use the current process ID so repeated
        calls in the same process use the same seed. Pass an integer to use a
        specific seed regardless of which process calls this method.

        A ratio of 0.0 is always off and 1.0 is always on. Intermediate ratios
        compare a repeatable draw for the seed and classifier name to the ratio.
        Other classifiers do not affect that draw. The seed is not stored.
        """
        if seed is None:
            seed = getpid()

        return {
            name: config.classifier_type
            for name, config in self.get_classifier_type_configs().items()
            if config.enabled_ratio == 1.0
            or (
                config.enabled_ratio > 0.0
                and Random(f"{seed}:{name}").random() < config.enabled_ratio
            )
        }


@dataclass
class ContentTypeConfig:
    """
    Holder for ContentType configuration.
    """

    # Content types that are not enabled should not be used in hashing/matching
    enabled: bool
    content_type: t.Type[ContentType]


class IContentTypeConfigStore(metaclass=abc.ABCMeta):
    """Interface for accessing ContentType configuration"""

    @abc.abstractmethod
    def get_content_type_configs(self) -> t.Mapping[str, ContentTypeConfig]:
        """
        Return all installed content types.
        """


@dataclass
class SignalTypeIndexBuildCheckpoint:
    """
    A point at which the index has been built up to.

    This feature allows the index to skip a build when nothing has changed,
    which is mostly useful for debugging. Once you have enough ongoing
    changes to the db, the value of eliding builds goes down, and
    a naive implementation could not even store this.

    The key check is the DB's last added hash id, and the total hash count
    """

    # When the most recent item in the bank was added
    # allows for optional fast incremental build for additions
    last_item_timestamp: int
    # What was the id of the last added id to the DB on build
    last_item_id: int
    # What is the total hash db size (to account for removals)
    total_hash_count: int

    @classmethod
    def get_empty(cls):
        """Represents a checkpoint for an empty index / no hashes."""
        return cls(last_item_timestamp=-1, last_item_id=-1, total_hash_count=0)


@dataclass(frozen=True)
class SignalIndexAndCheckpoint:
    """A built index, and the checkpoint that it was built up to."""

    index: SignalTypeIndex[int]
    checkpoint: SignalTypeIndexBuildCheckpoint


class ISignalTypeIndexStore(metaclass=abc.ABCMeta):
    """
    Interface for accessing index objects.

    In the SignalType interfaces, SignalTypeIndex is a large object that
    contains all the information needed to match content known to the system.

    This means that the index size is ultimately limited by available memory.
    Extensions of OMM looking to solve this scaling problem may need to redesign
    the bank -> indexing -> index flow, shard the index, or other tricks.

    This approach provides a simple backup approach that will work with any
    properly implemented SignalType.
    """

    def get_current_signal_type_index(
        self, signal_type: t.Type[SignalType]
    ) -> t.Optional[SignalIndexAndCheckpoint]:
        """
        Return the built index for this SignalType with its checkpoint.

        Returns None if there is no index.

        Implement this: it will be required (abstract) in 2.x.x. The index and
        checkpoint must be from the same build, even if the index is replaced
        during the call.

        The default is for stores that only have the deprecated getters. It
        can't promise that, because the index can be replaced between the two
        calls. It raises NotImplementedError if the store doesn't have them.
        """
        # The checkpoint has to be first. If the index is replaced in between,
        # the new index gets the old checkpoint, and a caller that polls for
        # changes loads it again. The other way around, the old index would
        # look current until the next build.
        checkpoint = self.get_last_index_build_checkpoint(signal_type)
        if checkpoint is None:
            return None
        index = self.get_signal_type_index(signal_type)
        if index is None:
            return None
        return SignalIndexAndCheckpoint(index, checkpoint)

    # Deprecated: use get_current_signal_type_index(). To be removed in 2.x.x
    def get_signal_type_index(
        self,
        signal_type: t.Type[SignalType],
    ) -> t.Optional[SignalTypeIndex[int]]:
        """
        Deprecated: use and implement get_current_signal_type_index() instead.

        Return the built index for this SignalType.

        For OMM, the indexed values are the ids of BankedContent
        """
        raise NotImplementedError(
            f"{type(self).__name__} doesn't implement get_signal_type_index(), "
            "which is deprecated: use get_current_signal_type_index()"
        )

    @abc.abstractmethod
    def store_signal_type_index(
        self,
        signal_type: t.Type[SignalType],
        index: SignalTypeIndex,
        checkpoint: SignalTypeIndexBuildCheckpoint,
    ) -> None:
        """
        Persists the signal type index, potentially replacing a previous version.
        """

    # Deprecated: use get_current_signal_type_index(). To be removed in 2.x.x
    def get_last_index_build_checkpoint(
        self, signal_type: t.Type[SignalType]
    ) -> t.Optional[SignalTypeIndexBuildCheckpoint]:
        """
        Deprecated: use and implement get_current_signal_type_index() instead.

        Returns checkpoint for last index build if it exists
        """
        raise NotImplementedError(
            f"{type(self).__name__} doesn't implement "
            "get_last_index_build_checkpoint(), which is deprecated: "
            "use get_current_signal_type_index()"
        )


@dataclass
class SignalExchangeAPIConfig:
    """
    Holder for SignalExchangeAPIConfig configuration.
    """

    api_cls: TSignalExchangeAPICls
    credentials: t.Optional[auth.CredentialHelper] = None

    @property
    def supports_auth(self):
        """Whether this API takes credentials for authentification"""
        return issubclass(self.api_cls, auth.SignalExchangeWithAuth)

    def set_credentials_from_json_dict(self, d: dict[str, t.Any]) -> None:
        if not self.supports_auth:
            raise ValueError(f"{self.api_cls.get_name()} does not support credentials")
        cred_cls = t.cast(
            auth.SignalExchangeWithAuth, self.api_cls
        ).get_credential_cls()
        self.credentials = dataclass_json.dataclass_load_dict(d, cred_cls)


@dataclass(kw_only=True)
class FetchStatus:
    checkpoint_ts: t.Optional[int]

    running_fetch_start_ts: t.Optional[int]

    last_fetch_complete_ts: t.Optional[int]
    last_fetch_succeeded: t.Optional[bool]
    up_to_date: bool

    fetched_items: int

    @property
    def fetch_in_progress(self) -> bool:
        return self.running_fetch_start_ts is not None

    @classmethod
    def get_default(cls) -> "FetchStatus":
        return cls(
            checkpoint_ts=None,
            running_fetch_start_ts=None,
            last_fetch_complete_ts=None,
            last_fetch_succeeded=None,
            up_to_date=False,
            fetched_items=0,
        )


class UploadState(Enum):
    # Not tried yet
    PENDING = "pending"
    # Tried, but we don't know that it worked: it failed or was interrupted.
    # The exchange may still have it, for example if we only missed the
    # response, and then we don't know its exchange_id.
    UPLOAD_ATTEMPTED = "upload_attempted"
    UPLOADED = "uploaded"
    # The exchange doesn't take it, so it isn't tried again
    UNSUPPORTED = "unsupported"


@dataclass
class SignalUpload:
    """The state of one signal to upload to an exchange."""

    signal_type: str  # SignalType.get_name()
    signal_str: str
    state: UploadState = UploadState.PENDING
    # The key of the exchange's record for the upload, if it gave one: a
    # TUpdateRecordKey of its API
    exchange_id: t.Union[None, str, int, t.Tuple[str, str]] = None


@dataclass
class ExchangeUploads:
    """
    The signals that one item of some system has for one exchange.

    The first three fields are the unique key. The exchange store doesn't
    know what the systems are, or whether the item still exists. An item can
    have several signals, and several of the same type.
    """

    exchange_name: str
    system: str  # What the signals come from, for example banked content
    system_id: str  # The item's id in that system
    signals: t.List[SignalUpload] = field(default_factory=list)


@dataclass(frozen=True)
class UnsyncedOpinion:
    """Our opinion of a fetched record, not yet shared with its exchange"""

    # As fetch_iter() returned it
    key: t.Any
    # The stored record, as last fetched
    value: FetchedSignalMetadata
    # ON_PLATFORM for a match, or a label
    opinion: SignalOpinionCategory
    # The signal types that content matched the record on
    signal_types: t.Sequence[t.Type[SignalType]]


class ISignalExchangeStore(metaclass=abc.ABCMeta):
    """Interface for accessing SignalExchange configuration"""

    def exchange_apis_get_installed(self) -> t.Mapping[str, TSignalExchangeAPICls]:
        """
        Return all installed SignalExchange types.
        """
        return {k: v.api_cls for k, v in self.exchange_apis_get_configs().items()}

    @abc.abstractmethod
    def exchange_apis_get_configs(self) -> t.Mapping[str, SignalExchangeAPIConfig]:
        """
        Returns the configuration for all installed exchange types
        """

    @abc.abstractmethod
    def exchange_api_config_update(self, cfg: SignalExchangeAPIConfig) -> None:
        """
        Update the config for an installed exchange API.
        """

    @abc.abstractmethod
    def exchange_update(
        self, cfg: CollaborationConfigBase, *, create: bool = False
    ) -> None:
        """
        Create or update a collaboration/exchange.

        If create is false, if the name doesn't exist it will throw
        If create is true, if the name already exists it will throw
        """

    @abc.abstractmethod
    def exchange_delete(self, name: str) -> None:
        """
        Delete collaboration/exchange.

        No exception is thrown if a config with that name doesn't exist
        """

    @abc.abstractmethod
    def exchanges_get(self) -> t.Mapping[str, CollaborationConfigBase]:
        """
        Get all collaboration configs.

        Collaboration configs control the syncing of data from external
        sources to banks of labeled content locally.
        """

    def exchange_get(self, name: str) -> t.Optional[CollaborationConfigBase]:
        """Get one collaboration config, if it exists"""
        return self.exchanges_get().get(name)

    @abc.abstractmethod
    def exchange_get_fetch_status(self, name: str) -> FetchStatus:
        """
        Get the last fetch status.
        """

    @abc.abstractmethod
    def exchange_get_fetch_checkpoint(
        self, name: str
    ) -> t.Optional[FetchCheckpointBase]:
        """
        Get the last fetch checkpoint.

        If there is no previous fetch, returns None.
        """

    @abc.abstractmethod
    def exchange_get_client(
        self, collab_config: CollaborationConfigBase
    ) -> TSignalExchangeAPI:
        """Return an auth'd and initialized client for a collab"""

    def exchange_request_full_refetch(self, collab_name: str) -> None:
        """
        Make the next fetch for this collab start over, without a checkpoint.

        Unlike deleting the collab, its stored records are kept until that
        fetch is up to date: then any it didn't see are deleted, as if the
        API had deleted them.

        Optional and experimental: it's being tried out in the CLI, so other
        implementations may not support it yet, and it may change.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def exchange_start_fetch(self, collab_name: str) -> None:
        """Record the start of a fetch attempt for this collab"""

    @abc.abstractmethod
    def exchange_complete_fetch(
        self, collab_name: str, *, is_up_to_date: bool, exception: bool
    ) -> None:
        """
        Record that the fetch has completed, as well as how the fetch went.
        """

    @abc.abstractmethod
    def exchange_commit_fetch(
        self,
        collab: CollaborationConfigBase,
        old_checkpoint: t.Optional[FetchCheckpointBase],
        # The merged data from sequential fetches of the API
        dat: t.Dict[t.Any, t.Any],
        # The last checkpoint received by the API
        checkpoint: FetchCheckpointBase,
    ) -> None:
        """
        Commit a sequentially fetched set of data from a fetch().

        The old checkpoint can be used in two ways:
            1. As a very weak attempt to prevent stomping old data in the
               case of two process trying to commit at the same time.
            2. If is_stale() is true, the storage can attempt to do something
               smarter than dropping all data and reloading, which can prevent
               the index from "flapping" if all the data is the same.
        """

    @abc.abstractmethod
    def exchange_get_data(
        self,
        collab_name: str,
        key: TUpdateRecordKey,
    ) -> FetchedSignalMetadata:
        """
        Get API-specific collaboration data by key.

        This is only stored if the configuration for the exchange enables it,
        otherwise an exception should be thrown.
        """

    def exchange_set_opinion(
        self,
        collab_name: str,
        key: TUpdateRecordKey,
        opinion: SignalOpinionCategory,
        signal_types: t.Iterable[t.Type[SignalType]],
    ) -> bool:
        """
        Store our own opinion of a fetched record, to share with the exchange.

        This only stores it, as not yet shared: nothing is sent to the API.
        The signal types are those that content matched the record on, which
        some APIs need. Raises KeyError if there is no such record.

        ON_PLATFORM records that our content matched the record. It never
        replaces an opinion already stored, whether shared or not: a match
        is shared once, and feedback says more than a match does.

        Returns whether the record's opinion is now this one, not yet
        shared. For ON_PLATFORM, that includes a match stored earlier that
        hasn't been shared, so matching again retries it.

        Optional and experimental: it's being tried out in the CLI, so other
        implementations may not support it yet, and it may change.
        """
        raise NotImplementedError

    def exchange_mark_opinion_synced(
        self,
        collab_name: str,
        key: TUpdateRecordKey,
        opinion: SignalOpinionCategory,
    ) -> None:
        """
        Record that the exchange accepted our opinion of a record.

        Does nothing if the stored opinion is no longer this one, for example
        because a label replaced a match while it was being sent, or if the
        record is gone.

        Optional and experimental, like exchange_set_opinion.
        """
        raise NotImplementedError

    def exchange_yield_unsynced_opinions(
        self, exchange_name: str, batch_size: int = 100
    ) -> t.Iterator[UnsyncedOpinion]:
        """
        Yield our opinions of an exchange's records that aren't synced yet.

        They're read in batches, in no particular order. Unlike
        exchange_yield_upload_state, the caller may store opinions or mark
        them synced while iterating. Each is yielded as it was when its batch
        was read. Signal types the store doesn't know are left out.

        Optional and experimental, like exchange_set_opinion.
        """
        raise NotImplementedError

    def exchange_yield_upload_state(
        self, exchange_name: str, batch_size: int = 100
    ) -> t.Iterator[ExchangeUploads]:
        """
        Yield everything stored about uploads to an exchange, in batches.

        This includes every system's uploads, finished or not, so it can be
        too much to hold in memory. They're in no particular order. Finish
        iterating before calling exchange_set_upload_state.

        Optional and experimental, like exchange_set_opinion.
        """
        raise NotImplementedError

    def exchange_set_upload_state(self, uploads: t.Iterable[ExchangeUploads]) -> None:
        """
        Store the state of uploads, replacing any with the same key.

        This only stores it: nothing is sent to the API. Raises KeyError if
        there is no such exchange. Uploads are deleted with their exchange.

        Optional and experimental, like exchange_set_opinion.
        """
        raise NotImplementedError


@dataclass
class BankConfig:
    # In suppresses, stands for every bank, including ones created later
    ALL_BANKS: t.ClassVar[str] = "*"

    # UPPER_WITH_UNDER syntax
    name: str
    # 0.0-1.0 - what percentage of contents should be
    # considered a match? Seeded by target content
    matching_enabled_ratio: float
    # The names of the banks whose matches are dropped when content also
    # matches this bank, or ALL_BANKS. They don't need to exist (yet).
    # Empty for a normal bank. Otherwise, this is an ignore bank: it only
    # suppresses, and isn't reported as a match itself.
    suppresses: t.Set[str] = field(default_factory=set)

    @property
    def enabled(self) -> bool:
        return self.matching_enabled_ratio > 0.0


@dataclass
class BankContentConfig:
    """
    Configuration for a piece of content in a bank, representing both the content metadata and its associated signals.
    """

    ENABLED: t.ClassVar[int] = 1
    DISABLED: t.ClassVar[int] = 0

    # This is what is indexed in the indice and directly returned by
    # lookup
    id: int
    # Disable matching for just one seed content
    # Has some magic values as well:
    #   0 - disabled
    #   1 - enabled
    disable_until_ts: int
    # If this content is originally from a collaboration, includes
    # the name of the collaboration as well as the keys for use with
    # ICollaborationStore.get_collab_data
    collab_metadata: t.Mapping[str, t.Sequence[str]]
    original_media_uri: t.Optional[str]

    bank: BankConfig

    @property
    def enabled(self) -> bool:
        if self.disable_until_ts == 0:
            return False
        if self.disable_until_ts == 1:
            return True
        return self.disable_until_ts <= time.time()


@dataclass
class BankContentIterationItem:
    """
    An item streamed from the datastore for building the index.
    """

    signal_type_name: str
    signal_val: str
    bank_content_id: int
    bank_content_timestamp: int


class IBankStore(metaclass=abc.ABCMeta):
    """
     Interface for maintaining collections of labeled content (aka banks).

     The lifecycle of content is

          Content
             |
           (Hash)
             |
             v
          Signals
             |
        (Add to Bank)
             |
             v
    +-> id: BankContent
    |        |
    |   (Build Index)
    |        |
    |        v
    +--<-- Index <-- Query
    """

    @abc.abstractmethod
    def get_banks(self) -> t.Mapping[str, BankConfig]:
        """Return all bank configs"""

    def get_bank(self, name: str) -> t.Optional[BankConfig]:
        """Return one bank config"""
        return self.get_banks().get(name)

    @abc.abstractmethod
    def bank_update(
        self,
        bank: BankConfig,
        *,
        create: bool = False,
        rename_from: t.Optional[str] = None,
    ) -> None:
        """
        Update a bank config in the backing store.

        If create is false, will throw an exception if not already existing.
        If create is true, will throw an exception if it already exists
        If create is false and you're updating the name, rename_from must be provided
        """

    @abc.abstractmethod
    def bank_delete(self, name: str) -> None:
        """
        Delete a bank entirely.

        If no such bank exists, no exception is thrown.
        """

    # Bank content
    @abc.abstractmethod
    def bank_content_get(self, id: t.Iterable[int]) -> t.Sequence[BankContentConfig]:
        """Get the content config for a bank."""

    @abc.abstractmethod
    def bank_content_get_signals(
        self, id: t.Iterable[int]
    ) -> t.Dict[int, t.Dict[str, str]]:
        """Get signals for the given content IDs. Returns mapping of content_id -> signal_type -> signal_value."""

    @abc.abstractmethod
    def bank_content_update(self, val: BankContentConfig) -> None:
        """Update the content config for a bank"""

    @abc.abstractmethod
    def bank_add_content(
        self,
        bank_name: str,
        content_signals: t.Dict[t.Type[SignalType], str],
        config: t.Optional[BankContentConfig] = None,
    ) -> int:
        """
        Add content (Photo, Video, etc) to a bank, where it can match content.

        Indexing is not instant, there may be a delay before it match APIs can hit it.
        """

    @abc.abstractmethod
    def bank_remove_content(self, bank_name: str, content_id: int) -> int:
        """Remove content from bank by id"""

    @abc.abstractmethod
    def get_current_index_build_target(
        self, signal_type: t.Type[SignalType]
    ) -> SignalTypeIndexBuildCheckpoint:
        """
        Get information about the total bank size for skipping an index build

        Also what bank_yield_content() takes as after and until. Fields this
        store doesn't need for that or for skipping builds may be placeholders.
        """

    @abc.abstractmethod
    def bank_yield_content(
        self,
        signal_type: t.Optional[t.Type[SignalType]] = None,
        batch_size: int = 100,
        after: t.Optional[SignalTypeIndexBuildCheckpoint] = None,
        until: t.Optional[SignalTypeIndexBuildCheckpoint] = None,
    ) -> t.Iterator[BankContentIterationItem]:
        """
        Yield the entire content of the bank in batches.

        If a signal type is provided, will yield signals of that type if
        they are available for that content.

        after and until are checkpoints from get_current_index_build_target().
        Content added by until is yielded, except what was added by after, so
        an index built up to after can be brought up to until. Content changed
        or removed in between needn't be. Implementations may raise
        NotImplementedError if either is given.
        """


class IUnifiedStore(
    IContentTypeConfigStore,
    ISignalTypeConfigStore,
    ISignalExchangeStore,
    ISignalTypeIndexStore,
    IBankStore,
    metaclass=abc.ABCMeta,
):
    """
    All the store classes combined into one interfaces.

    This is probably the most common way to use this, especially early on
    in development - the option to pass them more narrowly is helpful
    mostly for typing.
    """


@dataclass
class SignalQueryHistoryRecord:
    """
    The record of a match attempt against stored signals
    """

    kind: str  # Some of the starting types: "file", "url", "raw_hash"
    content_ref: str  # The literal file or URL argument, or empty if raw hashes
    signal_type_name_to_signal: dict[str, str]
    content_type_name: str = ""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: int = field(
        default_factory=lambda: int(time.time())
    )  # The time of the query

    def __str__(self) -> str:
        """Oneline string for logging"""
        dt = datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %I:%M%p")
        return f"m{self.id} {dt} {self.kind} {self.content_ref}"

    def pretty_str(self) -> str:
        """Multiline string for humans"""
        pieces = [str(self)]
        for st_name, signal in self.signal_type_name_to_signal.items():
            pieces.append(f"  {st_name} {signal}")
        return "\n".join(pieces)


class ISignalQueryHistoryStore(abc.ABC):
    """
    Store and access recent lookup queries against the system.

    There are some useful features you can unlock if you can remember
    recent queries against the your datasets. For example, building a
    map of 'recent uploads' can help you cluster and understand trends
    in content on your platform.

    Depending on the implementation, this may not be persisted (e.g.
    only in-memory).
    """

    @classmethod
    @abc.abstractmethod
    def init(cls, limit: int | None = 1000) -> t.Self:
        """
        Access a store that retains the newest `limit` records on append.

        Use limit = None to store as much as the implementation allows.
        """

    @abc.abstractmethod
    def list(self, last_n: int | None = None) -> list[SignalQueryHistoryRecord]:
        """
        Return up to last_n records, newest first, or None for all available.
        """

    @abc.abstractmethod
    def append(self, record: SignalQueryHistoryRecord) -> str:
        """
        Save a new record, possibly discarding older records.

        The implementation may dedupe based on inputs.

        Returns the ID assigned to the record
        (usually the same as the one passed in)
        """

    @abc.abstractmethod
    def get(self, id: str) -> SignalQueryHistoryRecord | None:
        """Return the record with this ID, or None if it isn't retained."""

    def __enter__(self) -> t.Self:
        """
        If flushing history is slow, defer flushing history until exit.

        If the implementation supports it, it will hold persisting history
        until the final __exit__ is called.

        This is primarily meant as an optimization for the CLI, and most
        implementations don't need it.
        """
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ):
        """Flush history if the implementation supports it"""
        pass
