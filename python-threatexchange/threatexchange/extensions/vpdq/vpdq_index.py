# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Implementation of SignalTypeIndex abstraction for VPDQ by wrapping
vpdq_faiss.
"""

import array
import binascii
from dataclasses import dataclass
import typing as t

from threatexchange.signal_type.index import (
    SignalSimilarityInfo,
    SignalTypeIndex,
    IndexMatch,
    T as IndexT,
)
from threatexchange.extensions.vpdq.vpdq_faiss import VPDQHashIndex
from threatexchange.extensions.vpdq.vpdq_util import (
    VpdqCompactFeature,
    prepare_vpdq_feature,
    VPDQ_QUALITY_THRESHOLD,
    VPDQ_DISTANCE_THRESHOLD,
    VPDQ_QUERY_MATCH_THRESHOLD_PERCENT,
    VPDQ_INDEX_MATCH_THRESHOLD_PERCENT,
)

Self = t.TypeVar("Self", bound="VPDQIndex")


@dataclass
class VPDQSimilarityInfo(SignalSimilarityInfo):
    query_match_percent: float
    compared_match_percent: float

    def pretty_str(self) -> str:
        return f"{self.query_match_percent:.0f}%[{self.compared_match_percent:.0f}%]"


class VPDQIndex(SignalTypeIndex[IndexT]):
    """
    Wrapper around the vpdq faiss index lib using VPDQHashIndex
    """

    def __init__(
        self,
        quality_threshold: int = VPDQ_QUALITY_THRESHOLD,
        query_match_threshold_pct: float = VPDQ_QUERY_MATCH_THRESHOLD_PERCENT,
        index_match_threshold_pct: float = VPDQ_INDEX_MATCH_THRESHOLD_PERCENT,
    ) -> None:
        super().__init__()
        self.index: VPDQHashIndex = VPDQHashIndex()
        self._clear_entries()
        self.quality_threshold = quality_threshold
        self.query_match_threshold_pct = query_match_threshold_pct
        self.index_match_threshold_pct = index_match_threshold_pct

    @classmethod
    def build(
        cls: t.Type[Self],
        entries: t.Iterable[t.Tuple[str, IndexT]],
        quality_threshold: int = VPDQ_QUALITY_THRESHOLD,
        query_match_threshold_pct: float = VPDQ_QUERY_MATCH_THRESHOLD_PERCENT,
        index_match_threshold_pct: float = VPDQ_INDEX_MATCH_THRESHOLD_PERCENT,
    ) -> Self:
        ret = cls(
            quality_threshold, query_match_threshold_pct, index_match_threshold_pct
        )
        ret.add_all(entries)
        return ret

    def _clear_entries(self) -> None:
        self._entries: t.List[IndexT] = []
        self._entry_idx_to_frame_count = array.array("i")
        self._unique_pdq_to_index_idx: t.Dict[bytes, int] = {}
        # Most frames belong to one entry, so only shared frames get a list
        self._index_idx_to_first_entry_idx = array.array("i")
        self._index_idx_to_more_entry_idx: t.Dict[int, t.List[int]] = {}

    def add(self, signal_str: str, entry: IndexT) -> None:
        features = prepare_vpdq_feature(signal_str, self.quality_threshold)
        if not features:
            raise ValueError(
                "Empty video after deduping/filtering should not be indexed"
            )
        unique_features = self._add_entry(features, entry)
        if unique_features:
            self.index.add_single_video(unique_features)

    def _add_entry(
        self, features: t.List[VpdqCompactFeature], entry: IndexT
    ) -> t.List[VpdqCompactFeature]:
        """Record an entry's frames, returning the ones no other entry has"""
        entry_id = len(self._entries)
        self._entries.append(entry)
        self._entry_idx_to_frame_count.append(len(features))
        unique_features = []
        for f in features:
            pdq = binascii.unhexlify(f.pdq_hex)
            idx = self._unique_pdq_to_index_idx.get(pdq)
            if idx is None:
                self._unique_pdq_to_index_idx[pdq] = len(self._unique_pdq_to_index_idx)
                self._index_idx_to_first_entry_idx.append(entry_id)
                unique_features.append(f)
            else:
                self._index_idx_to_more_entry_idx.setdefault(idx, []).append(entry_id)
        return unique_features

    def _entry_ids(self, index_idx: int) -> t.Iterator[int]:
        yield self._index_idx_to_first_entry_idx[index_idx]
        yield from self._index_idx_to_more_entry_idx.get(index_idx, ())

    def query(self, query_hash: str) -> t.List[IndexMatch[IndexT]]:
        """Searches this VPDQ index for query hashes within the index that are no more than the threshold away
        from the query hashes by hamming distance.

        Args:
            query_hash : Query VPDQ hash

        Returns:
            List of VPDQIndexMatch
        """
        features = prepare_vpdq_feature(query_hash, self.quality_threshold)
        if not features:
            return []
        results = self.index.search_with_distance_in_result(
            features, VPDQ_DISTANCE_THRESHOLD
        )
        query_matched: t.Dict[int, t.Set[str]] = {}
        index_matched: t.Dict[int, t.Set[int]] = {}
        matches: t.List[IndexMatch[IndexT]] = []
        for hash in results:
            for match in results[hash]:
                # query_str =>  (matched_idx, distance)
                index_idx = match[0]
                for entry_id in self._entry_ids(index_idx):
                    if entry_id not in query_matched:
                        query_matched[entry_id] = set()
                    query_matched[entry_id].add(hash)

                    if entry_id not in index_matched:
                        index_matched[entry_id] = set()
                    index_matched[entry_id].add(index_idx)
        for entry_id in query_matched.keys():
            query_matched_percent = len(query_matched[entry_id]) * 100 / len(features)
            index_matched_percent = (
                len(index_matched[entry_id])
                * 100
                / self._entry_idx_to_frame_count[entry_id]
            )
            if (
                query_matched_percent >= self.query_match_threshold_pct
                and index_matched_percent >= self.index_match_threshold_pct
            ):
                matches.append(
                    IndexMatch(
                        VPDQSimilarityInfo(
                            query_matched_percent, index_matched_percent
                        ),
                        self._entries[entry_id],
                    )
                )
        return matches

    def __setstate__(self, d: t.Dict[str, t.Any]) -> None:
        """Implemented for pickle version compatibility."""
        # 1.2.19 => next:
        ### per-frame feature lists and lookups replaced by compact bookkeeping
        old_entries = d.pop("_entry_idx_to_features_and_entries", None)
        d.pop("_index_idx_to_vpdqHex_and_entry", None)
        d.pop("_unique_vpdqHex_to_index_idx", None)
        self.__dict__ = d
        if old_entries is not None:
            self._clear_entries()
            for features, entry in old_entries:
                self._add_entry(features, entry)
