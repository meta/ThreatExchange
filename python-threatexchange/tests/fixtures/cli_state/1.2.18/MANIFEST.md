# Reproduce the pytx 1.2.18 state fixture

Use the published [`threatexchange` 1.2.18 wheel](https://pypi.org/project/threatexchange/1.2.18/#files)
(SHA-256 `ec78826518fd192af279754dea443e640b24517baedba537ee41fd8c8dc35a43`) in a
separate, offline and credential-free Linux x86-64 CPython 3.11 environment.
The writer used NumPy 2.4.6 and `faiss-cpu` 1.16.0. The PDQ index includes native
FAISS data; this fixture does not guarantee portability across platforms or
FAISS versions. Run the installed 1.2.18 CLI in a disposable filesystem:

```sh
export LC_ALL=C.UTF-8 TZ=UTC PYTHONHASHSEED=0
export TX_STATEDIR="$(mktemp -d)"
mkdir -p /fixture-input/three-pdq-smoke
printf '%s\n' \
  'raw_text pytx compatibility sentinel violet orchard' \
  'video_md5 e50c366f61b0b3f194df5fd1340216ea' \
  'pdq 99da02cf75abeabe989bc5f654a292ba03f2abe3fd3a04df0ec64debbadf19a6' \
  'pdq de6123cdf7135022909272bf01dc6056a876af2fe1890b70801e05a81975e8bb' \
  'pdq f1bb666b09373d79c33c0095f795a955d46f23b294c6ca7a9173086ed486c2e5' \
  > /fixture-input/three-pdq-smoke/signals.txt
tx config collab edit local_file --create CompatSmoke --filename /fixture-input/three-pdq-smoke/signals.txt
tx fetch --only-api local_file --only-collab CompatSmoke --skip-index-rebuild
tx dataset -r -s raw_text video_md5 pdq -c CompatSmoke
```

Keep the generated config, fetched state, and indexes unchanged. Do not copy
the input file or the temporary DBM database. The test reads only this reviewed
synthetic snapshot; it never runs the writer or loads external pickles.
