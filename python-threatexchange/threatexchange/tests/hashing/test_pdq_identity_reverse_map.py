# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle
from hashlib import sha256

import faiss
import pytest

from threatexchange.signal_type.pdq.pdq_faiss_matcher import PDQMultiHashIndex

HASHES = [sha256(str(i).encode()).hexdigest() for i in range(5)]


def test_position_ids_skip_the_reverse_map_after_add_and_reload():
    index = PDQMultiHashIndex()
    index.add(HASHES[:3], range(3))
    assert index.index_rev_map is None

    restored = pickle.loads(pickle.dumps(index))
    assert restored.index_rev_map is None
    assert restored.search(HASHES[:3], 0, return_as_ids=True) == [[0], [1], [2]]
    assert [restored.hash_at(i) for i in range(3)] == HASHES[:3]
    with pytest.raises(KeyError):
        restored.hash_at(3)


def test_custom_id_append_restores_reverse_lookup():
    index = PDQMultiHashIndex()
    index.add(HASHES[:3], range(3))
    index.add(HASHES[3:], [31, 1])

    restored = pickle.loads(pickle.dumps(index))
    assert restored.index_rev_map == {0: 0, 1: 4, 2: 2, 31: 3}
    assert restored.hash_at(1) == HASHES[4]
    assert restored.hash_at(31) == HASHES[3]
    with pytest.raises(KeyError):
        restored.hash_at(3)


def test_missing_vector_view_keeps_reverse_lookup(monkeypatch):
    index = PDQMultiHashIndex()
    index.add(HASHES[:3], range(3))
    data = pickle.dumps(index)

    monkeypatch.delattr(faiss, "rev_swig_ptr")
    restored = pickle.loads(data)
    assert restored.index_rev_map == {0: 0, 1: 1, 2: 2}
    assert restored.hash_at(1) == HASHES[1]
    restored.add(HASHES[3:4], [31])
    assert restored.hash_at(31) == HASHES[3]


def test_disposed_identity_index_rejects_hash_at():
    index = PDQMultiHashIndex()
    index.add(HASHES[:3], range(3))
    index.dispose()
    index.dispose()
    with pytest.raises(KeyError):
        index.hash_at(1)
