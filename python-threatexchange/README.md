# python-threatexchange

A Python Library to simplify the exchange and use of trust & safety information, especially media hash exchanges. It also contains a CLI called `threatexchange` to demonstrate the functionality.

python-threatexchange is designed to be extensible and comes with a simple model of adding new functionality.

To get similar functionality in a deployable service, check out hasher-matcher-actioner.

![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/meta/ThreatExchange/python-threatexchange-ci.yaml?branch=main) ![PyPI - Python Version](https://img.shields.io/pypi/pyversions/threatexchange) ![PyPI - Downloads](https://img.shields.io/pypi/dm/threatexchange) ![PyPI](https://img.shields.io/pypi/v/threatexchange) [![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

## Installation

python-threatexchange requires Python 3.11 or newer (older versions are end of life; see [CONTRIBUTING](CONTRIBUTING.md#supported-python-versions)). Note that the Python that ships with macOS is older than this; install a newer one, e.g. with [`uv`](https://docs.astral.sh/uv/).

If you don't have `pip`, learn how to install it [here](https://pip.pypa.io/en/stable/installation/).

```bash
$ python3 -m pip install threatexchange --upgrade
```

Or, with `uv`, which can fetch a suitable Python for you:

```bash
$ uv tool install --python 3.11 threatexchange
```

### Docker File

A Dockerfile is provided which allows you to run the CLI with minimal dependencies.

```
$ docker build --tag threatexchange .
```

# Introduction

Trust and safety is a generally hard problem. An issue that makes the problem harder is that most platforms attempt to keep their platforms safe on their own, despite bad actors and viral content spreading from platform to platform. This results not only in duplicate effort in building out technical capability to detect harmful content, but also duplicate effort in preventing the spread of known harmful content, since each platform is fighting potentially the same copies of content on their own.

One technique that can allow platforms to combine efforts to combat harm is by sharing signatures of content that they have already detected on their own, or the inputs to various trust and safety tools that can be used to find harmful content. The most well-known are photo/video hash sharing programs like those operated by the National Center for Exploited and Missing Children (NCMEC) and the Global Internet Forum to Counter Terrorism, Southwest Grid for Learning’s StopNCII.org and Meta's ThreatExchange platform.

The python-threatexchange library aims to simplify the exchange of signals via platforms like the above, as well as provide a baseline of functionality available to simplify the testing and creation of new exchanges and techniques, as well as provide cross-compatibility.

A list of implemented interfaces for matching and exchange can be found in the [extensions README](https://github.com/meta/ThreatExchange/tree/main/python-threatexchange/threatexchange/extensions/README.md).

## Philosophy of the Library

This library is maintained by a small team at Meta with a limited range of experience, and so we will prioritize the use cases we are most familiar with. We believe that accessibility is a barrier for many platforms and so will put as much as we can in the open. We also understand that it may not make sense to use only publicly visible approaches, and welcome platform-specific modifications and derivatives. However, we also accept pull requests! If you think functionality is widely applicable, or you have a bug bothering you, we accept pull requests! If you are thinking a larger change may be needed (such as adding an entirely new subcommand to the CLI), we appreciate if you reach out to talk through a feature before submitting it!

# Key Concepts

Below is a quick overview of the key concepts. If you dig deeper into the library, there are additional considerations that might apply if you are creating your own extensions.

![basic concepts](https://user-images.githubusercontent.com/1654004/182606322-b7b4e627-c21f-47da-ac8c-f6a57d8ba9c6.png)

The basic flow of data through the system is:

1. Configure which sources of data (signals) you want to pull from (aka collaborations)
2. Download from all sources
3. Store the signals and build an efficient matching data structure (index)
4. Match content against stored signals

### Collaborations

A collaboration represents a single collection of data from a single API. This often ties to practical usage such as "A1 video hashes from the NCMEC industry database" or "terrorism photo hashes from Meta's ThreatExchange only from specific applications". In cases where a platform may want to test or take different actions on matching data from one location, Collaborations provide a way to do so.

### SignalType, Signals, Indices

A SignalType is the encapsulation of a technique that can be used to classify or detect content and the settings for detecting that content can be shared between platforms.

A serialization of data that can be used as an input to detect/match content is called a "signal", and this library enforces that every signal be representable has a python str class.

SignalType enforces that you provide "naive" or brute force versions of the techniques that can be used for correctness testing. By default, python-threatexchange will use a simple linear scan against these brute force methods. If there are more efficient methods for scanning large datasets, the SignalTypeIndex interface provides a place to store a more complex scaled technique.

### ContentType, Content

SignalTypes are usually not globally applicable, targeting only a specific type of content such as text, images, or URLs. Additionally, some types of content can be decomposed or processed to extract additional content. Take for example a URL to a post on a social media site with an embedded video hosted on a third site with a description and thumbnail.

```
URL: www.example.com/post/123
              |
              +-- Text: "Look at this cool video"
              |
              +-- Photo: <thumbnail preview>
              |
              +-- URL: www.content-host.com/321.mp4
                                 |
                                 + File: 321.mp4
                                           |
                                           + Video: <bytes>
                                                       |
                                                       + Images: <frame1>, <frame2>...
                                                       |             |
                                                       |             + Text: <from OCR>
                                                       |
                                                       + Audio: <bytes>
                                                                   |
                                                                   + Text: <computer generated transcript>
```

ContentType is a wrapper around traversing this graph and helping find out which techniques are applicable given a given input. It may make sense to create ContentTypes specific to your platform (such as a post type), or to represent specific combinations of signals. Certain imagery may only be harmful if accompanied by certain text and vice-versa.

### SignalExchangeAPI, Updates, Checkpoints, FetchedMetadata, Storage

A SignalExchangeAPI is a location that allows for the exchange of Signals. It's not expected that that every SignalExchangeAPI supports all signals, or that it is hosted by a third party - an API could just be a specific file on disk.

The interface defines how a full copy of signals for a single Collaboration can be fetched using sequential, checkpoint-able updates. It also must provide a solution for naive implementations of storage by merging a copy of the data in memory.

For some applications, the amount of data will be too large to fit in memory - in that case, a solution that can efficiently merge updates produced by the fetch() function is all that is needed.

### Extensions

This library can make use of extensions provided by any party, public or private, as long as they conform to the conventions established in the library. Extensions are a way to prototype out new techniques and quickly make them available in existing exchanges. Some exchanges, like ThreatExchange, allow sharing arbitrary data with arbitrary labels, and so a new technique can be rapidly demonstrated cross-platform even if not officially supported.

# `threatexchange` CLI

The `threatexchange` cli is designed to rapidly demonstrate the value of the library, and if you were in a pinch, could be the basis for an end-to-end solution if needed.

We try to keep the CLI working the same way from version to version, but its flags and output may sometimes change without warning. If you're planning to rely on it, see [what to expect when you upgrade](#the-cli), including how to ask us to keep something you use stable.

## Usage

While the CLI was designed for use with signal exchanges. The normal flow is roughly:

1. configure collaborations
2. fetch from APIs
3. build indices
4. match data
5. contribute labels and data

```bash
$ threatexchange --help  # The help should give a decent overview of functionalities

# Step 1: We can skip this step if using the sample data
$ threatexchange config collab edit ...

# Step 2: This will save progress, and we'll want to rerun it to get new data periodically
$ threatexchange fetch

# Step 3: This is done by default at the end of step 2, but you can also trigger it manually
$ threatexchange dataset rebuild-indices

# Step 4: You can match a variety of content and formats
$ threatexchange match text -- 'bball now?'
raw_text - (SAMPLE_SIGNALS) INVESTIGATION_SEED
trend_query - (SAMPLE_SIGNALS) INVESTIGATION_SEED
# Or print which bank content matched: <bank> <bank content id> <signal type> <distance>
$ threatexchange match --bank-content text -- 'bball now?'
SAMPLE_SIGNALS 23 raw_text 100%
SAMPLE_SIGNALS 26 trend_query -
# You can also debug matching by looking at what hashes are generated:
$ threatexchange hash video example.mp4
video_md5 f09791b743c21f26a189c33b798b8e46

# Step 5: Contribute labels
$ threatexchange label ...
```

### Viewing Signals

Use `stats` for unique signal counts, `print` for human-readable rows, and `csv`
for a CSV with columns `signal_type,signal_str,collab,category,tags`. CSV includes
a header even when the selection is empty, and one row per signal/collaboration
with its aggregate category and space-joined tags. Diagnostics go to stderr.

```bash
$ threatexchange dataset stats
$ threatexchange dataset stats -z                         # include zero counts
$ threatexchange dataset print -s url -S                  # signals only
$ threatexchange dataset csv -c SAMPLE_SIGNALS > out.csv
$ threatexchange dataset csv -C text -t example
```

`dataset rebuild-indices` manually rebuilds selected indexes from fetched data, which usually happens automatically after fetch.

`dataset share-sync` uploads the content you've confirmed and banked (`threatexchange label confirmed --bank`) to the exchanges configured with `--share-uploads`, and retries uploads that failed. It also retries the matches that `threatexchange match` couldn't share with exchanges configured with `--share-matched`.

Time queries against a saved index with `tx dataset index-benchmark pdq -q 1000`.
Add `-b 1000` to build an in-memory synthetic index from random signals and `--seed 0` to repeat the workload.

### Connecting to APIs and Getting Signals

#### A local file

This is the fastest way to experiment with the CLI functionality and saving contents

```
$ threatexchange hash photo https://github.com/meta/ThreatExchange/blob/main/pdq/data/misc-images/b.jpg?raw=true
pdq f8f8f0cee0f4a84f06370a22038f63f0b36e2ed596621e1d33e6b39c4e9c9b22
$ threatexchange hash photo https://github.com/meta/ThreatExchange/blob/main/pdq/data/misc-images/b.jpg?raw=true >> ~/file.txt
$ threatexchange config collab edit local_file --filename ~/file.txt 'file.txt' --create
$ threatexchange fetch
$ threatexchange match photo https://github.com/meta/ThreatExchange/blob/main/pdq/data/misc-images/b.jpg?raw=true
pdq - (file.txt) INVESTIGATION_SEED
```

#### ThreatExchange

If you have access to [Meta's ThreatExchange](https://developers.facebook.com/programs/threatexchange/), you can use the library with [PrivacyGroups](https://developers.facebook.com/docs/threat-exchange/reference/apis/threat-privacy-group) with [threat_updates](https://developers.facebook.com/docs/threat-exchange/reference/apis/threat-updates/) enabled.

```
# Step 1 - configure the default credentials
$ threatexchange config api fb_threatexchange --api-token '<TOKEN>'
# Step 1 Alternative 1 - TX_ACCESS_TOKEN Environment variable
$ TX_ACCESS_TOKEN='<TOKEN>'
$ export TX_ACCESS_TOKEN

# Step 1 Alternative 2 - ~/.txtoken file
$ touch ~/.txtoken
$ chmod 600 ~/.txtoken
$ echo '<TOKEN>' > ~/.txtoken

# Step 2 - import configuration
$ threatexchange config api fb_threatexchange -L
1012185296055235 'Example Collaboration' ...
$ threatexchange config api fb_threatexchange -I 1012185296055235

# Step 2 Alternative - manually configure via
$ threatexchange config collab edit fb_threatexchange ...

$ threatexchange fetch
```

`fetch` keeps a full local copy, which can be large. To pull just a slice instead, `api fb_threatexchange query` sends the filters to ThreatExchange, so only matching descriptors are downloaded, and writes them as CSV (or `--format jsonl`). Nothing is stored locally.

```
# Everything in a collaboration tagged csam, as a CSV
$ threatexchange api fb_threatexchange query -c 'Example Collaboration' --tags csam -o csam.csv

# PDQ hashes from one member, marked malicious, since the start of the year
$ threatexchange api fb_threatexchange query -g 1012185296055235 --type HASH_PDQ --status MALICIOUS \
    --owner 1234567890 --since 2026-01-01 --columns indicator,tags,added_on

$ threatexchange api fb_threatexchange query --help   # all the filters
```

#### NCMEC Hash API

The [National Center for Exploited and Missing Children (NCMEC)](https://www.missingkids.org/) hosts a number of media hash exchanges related to Child Sexual Abuse Material (CSAM). If you have an account with NCMEC and credentials, you download and use hashes from that API.

```
# Step 1 - configure the default credentials
$ threatexchange config api ncmec --credentials '<USER>' '<PASSWORD>'
# Step 1 Alternative 1 - TX_NCMEC_CREDENTIALS Environment variable
$ TX_NCMEC_CREDENTIALS='<USER>:<PASSWORD>'
$ export TX_NCMEC_CREDENTIALS

# Step 2 - set up config
# Example: NGO database only using esp=1
$ threatexchange config collab edit ncmec --create 'NCMEC NGO' --environment=NGO --only-esp-ids 1

$ threatexchange fetch
```

#### StopNCII.org

[StopNCII.org](https://stopncii.org/) allows people to upload hashes of intimate imagery/videos when someone is threatening to share them. If you are a partner with credentials, you can download and use hashes from that API.

```
# Step 1 - TX_STOPNCII_KEYS Environment variable - comma separated
$ TX_STOPNCII_KEYS='<FUNCTION_KEY>,<SUBSCRIPTION_KEY>'
$ export TX_STOPNCII_KEYS

# Step 1 Alternative - ~/.tx_stopncii_keys file
$ touch ~/.tx_stopncii_keys
$ chmod 600 ~/.tx_stopncii_keys
$ echo '<FUNCTION_KEY>,<SUBSCRIPTION_KEY>' > ~/.tx_stopncii_keys

# Step 2 - set up config
$ threatexchange config collab edit stop_ncii --create 'StopNCII'

$ threatexchange fetch
```

#### TechAgainstTerrorism.org

[TechAgainstTerrorism.org](https://techagainstterrorism.org/home) Tech Against Terrorism aims to save lives and prevent harm by disrupting terrorist activity online and upholding human rights. If you have access to the Tech Against Terrorism Hash List you can use your credentials to fetch the hashes from the API and use in your threatexchange workflow.

```
# Step 1 - configure the default credentials
$ threatexchange config api tat --credentials '<TCAP_USERNAME>' '<TCAP_PASSWORD>'

# Step 2 - set up config
$ threatexchange config collab edit tat --create 'TAT'

# Step 3 - fetch hashes
$ threatexchange -v fetch

# Step 4 - view dataset
$ threatexchange dataset stats
```

## Appendix

### State

The CLI stores state in `~/.threatexchange`. There are a few commands which will manipulate this directory, but if you need to factory reset, do `rm -r ~/.threatexchange`

We do our best to keep state from older versions working when you upgrade, but occasionally you may need a factory reset.

## General Expectation for Compatibility and Versioning

We strive to provide a stable library for use in production systems. To that end, we will use version numbers to help platforms which are using the threatexchange libraries in their own codebase.

### The CLI

We want the CLI to be something you can count on. We aim to keep it stable, and choose backwards-compatible approaches by default. We're also still improving it, so flags and output may sometimes change without warning, in any version. We do our best to keep your saved CLI state working when you upgrade.

If you're building something that you'll depend on, we recommend importing the library and using its core interfaces, such as SignalType, ContentType and SignalExchangeAPI. Try to avoid importing code from `threatexchange/cli/`, since it may change at any time.

**Does the CLI already do what you need?** That's great, and we'd love to hear about it! [Open an issue](https://github.com/meta/ThreatExchange/issues) telling us which commands, flags or output you use and how you use them in production, and we'll aim to preserve the behavior you rely on.

### The Library

Version numbers tell you what to expect when you upgrade the library.

Public Interfaces:

- Any API used in extensions (SignalType, ContentType, etc), including their names and paths.
  - Implementations of those APIs in the library (i.e. PDQSignal), (though excluding internal details of those implementations)

Private Interfaces/Internal Details:

- Everything under `threatexchange/cli/`, as described in [The CLI](#the-cli)

Version numbers:

1. Major versions (1.X.X => 2.0.0) Will have breaking changes
   1. Extensions (SignalType, ContentType, SignalExchangeAPI) may not be backwards compatible
   2. State (FetchedSignalMetadata, file formats): May not be compatible, but libraries may attempt to automatically migrate if possible. Tooling to migrate state may also be available.
   3. Library: Files may be moved or renamed
2. Minor versions (1.0.X => 1.1.X) May change public interfaces, but only in ways that are backwards compatible
   1. Extensions: May gain new methods, or have signatures with new arguments with defaults
   2. State: May be changed only if automatic migration is possible (`__setstate__` with pickle, TBD with dacite)
   3. Library: Files not in the public interface may be moved or renamed.
3. Revision numbers (1.0.0 => 1.0.1) will be fully backwards compatible.

### The CLI as an E2E Solution

While hasher-matcher-actioner is this repository's attempt at a scaled end-to-end solution, the CLI uses the same libraries and can emulate the same functionality.

In order to do that, you'll need to solve a few problems:

1. Storing and potentially distributing config files
2. Calling `threatexchange fetch` periodically
3. Distributing the produced indices
4. Connecting your content pipeline to `threatexchange match` from those indices
5. Routing matches to your own tooling and infrastructure.

Unless you are doing the above on a single machine, your favorite distributed filesystem may handle most of these problems (for example, syncing a single shared ~/.threatexchange directory).

Since the CLI may change between versions, we suggest pinning the version you use and trying out upgrades before rolling them out. You can also [let us know](https://github.com/meta/ThreatExchange/issues) which behavior you rely on, so we can aim to keep it stable.
