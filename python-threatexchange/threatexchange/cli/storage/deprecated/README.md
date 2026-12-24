# Deprecated CLI state

The CLI's storage from before `threatexchange/storage/interfaces.py`. Remove
this directory at the next major version, along with what uses it (search
for `legacy_`).

- `legacy_index_store.py`: `CliIndexStore`, the `<state>/index/*.index`
  files that `tx match` reads. Their payloads are fetched records.
  `FileSignalTypeIndexStore` replaces them, with bank content ids.
  `legacy_index_build.py` builds them.
- `legacy_fetched_state.py`: `CliSimpleState`, the
  `<state>/fetched/<api>/<collab>.state.pickle` files, replaced by the
  records in `FileExchangeAndBankStore`. `legacy_fetch_store_accessor.py`
  opens one per exchange API.
- `legacy_migration.py`: the one-time copy of the legacy fetched state into
  the exchange store, on upgrading.
