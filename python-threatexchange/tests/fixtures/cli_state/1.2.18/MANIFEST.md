# Reproduce the pytx 1.2.18 state fixture

Use the published [`threatexchange` 1.2.18 wheel](https://pypi.org/project/threatexchange/1.2.18/#files)
(SHA-256 `ec78826518fd192af279754dea443e640b24517baedba537ee41fd8c8dc35a43`) in a
separate, offline and credential-free Linux x86-64 CPython 3.11 environment.
Run the installed 1.2.18 CLI in a disposable filesystem:

```sh
export LC_ALL=C.UTF-8 TZ=UTC PYTHONHASHSEED=0
export TX_STATEDIR="$(mktemp -d)"
mkdir /fixture-input
printf '%s\n' 'pytx compatibility sentinel violet orchard' > /fixture-input/signals.txt
tx config collab edit local_file --create CompatSmoke --filename /fixture-input/signals.txt --signal-type raw_text
tx fetch --only-api local_file --only-collab CompatSmoke --skip-index-rebuild
tx dataset -r -s raw_text -c CompatSmoke
```

Keep the generated config, fetched state, and raw-text index unchanged. Do not
copy the input file or the temporary DBM database. The test reads only this
reviewed synthetic snapshot; it never runs the writer or loads external pickles.
