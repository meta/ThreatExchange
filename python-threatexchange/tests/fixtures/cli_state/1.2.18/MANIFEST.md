# threatexchange 1.2.18 CLI state: synthetic raw text

This snapshot covers one released writer and the current CLI reader. It covers
neither DBM layout compatibility nor native indexes (including FAISS/PDQ).
Do not use real signals, customer data, downloaded pickles, or user state here.

## Writer and recipe

- Published `threatexchange-1.2.18-py3-none-any.whl`, SHA-256
  `ec78826518fd192af279754dea443e640b24517baedba537ee41fd8c8dc35a43`.
  [Release source](https://github.com/meta/ThreatExchange/commit/d9362aaad985ee5985048d73a1bcadebe2f8544f),
  [publish workflow](https://github.com/meta/ThreatExchange/actions/runs/41899308481),
  [published artifact metadata](https://pypi.org/pypi/threatexchange/1.2.18/json).
  The wheel came from an approved internal mirror; all 108 shipped package
  files matched the release source byte for byte.
- Linux x86-64, little-endian; CentOS Stream 10, image source revision
  `1e2713200438f23f9b90a7fe9331221f2b5b3fbd`, SHA-256 of `/etc/os-release`
  `53becdcb963c47175120b8d5a43d8ae24c08ea83dff4f72e72f2fd67ed5f30d0`;
  CPython 3.11.9 (Red Hat build `3.11.9-2.el8_10`), glibc 2.39,
  OpenSSL `1.1.1zi-fb21`. The runner-local empty DBM was `dbm.gnu` and
  **is not included**. The writer imported NumPy 2.4.6 and FAISS 1.16.0 but
  did not serialize arrays or a native index.
- Use separate credential-free writer and reader environments. For the writer,
  use a disposable offline filesystem with `/fixture-input/signals.txt`
  containing exactly `pytx compatibility sentinel violet orchard` plus an LF
  (UTF-8 SHA-256 `f3b044a2889d03c3da94ead2ffcf4795f36b041a94767ecaa927a266cc9c7df9`).
  Set `PYTHONHASHSEED=0`, `LC_ALL=C.UTF-8`, `TZ=UTC`, and `TX_STATEDIR` to an
  empty private directory before invoking the installed 1.2.18 CLI:

  ```sh
  tx config collab edit local_file --create CompatSmoke --filename /fixture-input/signals.txt --signal-type raw_text
  tx fetch --only-api local_file --only-collab CompatSmoke --skip-index-rebuild
  tx dataset -r -s raw_text -c CompatSmoke
  ```

  Two isolated runs with fresh state and the same inputs agreed byte for byte
  on every allowlisted output. Copy those bytes unchanged. Neither the input
  file nor the old package belongs in the test run.

## Allowlisted outputs

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `config.json` | 2 | `44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a` |
| `collab_configs/CompatSmoke.json` | 142 | `585b0d7648bfa57d4c20797fa9d3210d9f85e017a49700b9a5a36f015fb4377d` |
| `fetched/local_file/CompatSmoke.state.pickle` | 319 | `c96805aa45e33effdd85d861f0a6ea5ef1f0d36d1f93e0853856b5612f6dff50` |
| `index/raw_text.index` | 230 | `d41e547b3bea5299d4eac605bb4aa3f563b9db31d55cb84bb2af044d1395a9ac` |

The global config is `{}`; the collaboration is enabled and points to the
writer-only path. Static `pickletools` inspection found one `FetchDelta` with
one raw-text update, `FetchedSignalMetadata`, and `FetchCheckpointBase`
(protocol 4). Its two `REDUCE` instructions restore the stored generic type
annotation through `_operator.getitem`, `typing.Tuple`, and `builtins.str`.
The index uses protocol 5 and contains one `LevenshteinLinearSearch` with the
same raw-text signal, collaboration name, and `FetchedSignalMetadata`.
There are no trailing bytes, out-of-band buffers, or native index data.

Treat changes to either pickle as executable-code changes: verify release
lineage and hashes, generate and inspect the bytes independently, then test
with the current reader before changing the checksum pins. Do not rewrite
this fixture to make a regression pass.

## Writer artifact lock

The generator used the following runtime dependencies. Native wheels are for
Linux x86-64 / CPython 3.11, or compatible ABI3 where listed as such. These
versions and hashes describe the **generator**, not requirements for pytest.

| Package/version | SHA-256 |
| --- | --- |
| certifi 2026.11.20 | `7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f` |
| charset-normalizer 3.5.3 | `2a6f937e0b70133d1f826d0a253331b6fe1a4c874808cc12e16f2fb8177042f4` |
| dacite 1.9.3 | `709a5ce19b3e888ddc488aa07c3cb6c9829197645e5ecd4e517a7cc1d9f40529` |
| faiss-cpu 1.16.0 (ABI3) | `876abdd551465c9a81c27eda6f42cbe76d17592acb582834e9ec53b763ff5724` |
| idna 3.20 | `ab7ae7122974553370f0bdb919e1a960b2cd1bc1ef0276416d896db81c14582c` |
| numpy 2.4.6 | `89cd468399cfd2504718f0ba50e410dca55a170b61a02ad92bb18c8a65186e93` |
| packaging 26.4 | `81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2` |
| pdqhash 0.2.9 | `15e6fa42d57843507cf287cdc5ef416a66d07d61eeae8a466847621e83118e18` |
| Pillow 13.0.0 | `a625df9a2a5597fa5e5266e01aefc82604bb85d291e3547981e863560d75da6c` |
| python-dateutil 2.9.0.post0 | `a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427` |
| requests 2.34.2 | `2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0` |
| six 1.17.0 | `4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274` |
| types-python-dateutil 2.9.0.20261122 | `c2c257d7ce04f8ede622bb2452223461ee3016872f59d2351522723073e226ff` |
| urllib3 2.8.0 | `0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3` |
| weighted-levenshtein 0.2.2 (locally built wheel) | `2b4c45085dbda9064b29ef9e4ebdcddc93130997d469f793702fcfc0c780d8a9` |

`weighted-levenshtein` was built offline from the Vault-mirrored 0.2.2 source
archive (`86ba91ad5a0b61126874e033bacdc4307c5addf2e3eda87cc22f1f17a51fdf25`)
with GCC 14.4.1, the matching 3.11.9 headers and these build wheels:

| Build package/version | SHA-256 |
| --- | --- |
| Cython 3.3.2 | `835fb36d75736f24792e4c056772dd920b037f0015cf7a618badcc1c8f52816c` |
| setuptools 84.2.1 | `ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2` |
| wheel 0.48.0 | `3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab` |

The CPython interpreter, standard library, and development header RPMs
(`python3.11`, `python3.11-libs`, `python3.11-devel`) have SHA-256
`998592d85548bf3482a4f86cc97349109b212057b253ad86287b83d7ccde17de`,
`f377fec0716d6169a7b47371b881f09c2e037d009f69db0235f1ebcad4cb1bd4`, and
`452a16de20308b0ab703f2dc7d1a2d152ea83afc9f3e1db1fe3285227c2e5683`, respectively.
