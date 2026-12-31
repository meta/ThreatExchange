# Deprecated CLI state

The CLI's storage from before `threatexchange/storage/interfaces.py`. Remove
this directory at the next major version, along with what uses it (search
for `legacy_`).

- `legacy_index_store.py`: `CliIndexStore`, the `<state>/index/*.index`
  files that `tx match` reads. Their payloads are fetched records.
  `FileSignalTypeIndexStore` replaces them, with bank content ids.
- `legacy_fetched_state.py`: `CliSimpleState`, the
  `<state>/fetched/<api>/<collab>.state.pickle` files, replaced by the
  records in `SqliteExchangeAndBankStore`. No longer written: only read, by
  `legacy_migration.py`. `legacy_fetch_store_accessor.py` opens one per
  exchange API.
- `legacy_migration.py`: the one-time copy of the legacy fetched state into
  the exchange store, on upgrading. Run by `tx fetch` and the `tx dataset`
  commands, before they read the exchange store.
  Also imports `<state>/collab_configs/*.json` into the exchange store, once,
  when its db is created.
- `legacy_index_build.py` builds the legacy indices from the exchange
  store's records (`SqliteExchangeAndBankStore.exchange_yield_data`).
