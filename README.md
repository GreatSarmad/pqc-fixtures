# pqc-fixtures

![Both envelopes hold the right paperwork. A thin envelope fits through the bank’s mail slot, while a thick packet gets stuck.](assets/bank-mail-slot.png)

A valid digital ID can still be too large for the system receiving it.

`pqc-fixtures` is a developer-first CLI for generating realistically oversized
post-quantum certificates, keys, chains, and TLS test fixtures. Its goal is to
help teams find fixed buffers, parser limits, database-column limits, and other
assumptions that can break during a post-quantum migration.

> [!WARNING]
> This project creates **TEST ONLY** cryptographic material. Generated keys and
> certificates must never be used as production credentials.

## Project status

This project is pre-release. Certificate-chain generation and the worst-case
presets work; see [Releases](https://github.com/GreatSarmad/pqc-fixtures/releases)
for the latest tagged build and always install the newest one — the bundled
OpenSSL engine is patched there when upstream ships a security release.

The CLI supports:

- `pqc-fixtures gen` — generate a post-quantum certificate chain and manifest
- `pqc-fixtures presets` — list the worst-case presets `gen` can generate
- `pqc-fixtures schema` — print the JSON Schema for `manifest.json`
- `pqc-fixtures engine` — diagnose the bundled OpenSSL engine
- `pqc-fixtures --help` / `--version`

ML-KEM key artifacts, `serve`, and the GitHub Action are not implemented yet.
See [ROADMAP.md](ROADMAP.md) for the delivery sequence.

## Install

Download the `.tar.gz` and matching `.tar.gz.sha256` from the same published
[release](https://github.com/GreatSarmad/pqc-fixtures/releases). Put just that
pair in a fresh directory and open a terminal there. Choose the archive for
your machine.

| `uname -s` | `uname -m` | Archive suffix |
|---|---|---|
| Darwin | arm64 | `darwin-arm64` |
| Linux | x86_64 | `linux-amd64` |
| Linux | aarch64 or arm64 | `linux-arm64` |

One archive supplies the CLI and its OpenSSL engine. Generation runs offline
and requires neither Go nor a system OpenSSL installation.

### Verify the download

Check the archive against its checksum. On Linux, `sha256sum -c` also works.

```sh
shasum -a 256 -c ./*.tar.gz.sha256
```

For `v0.0.4` and later, use the [GitHub CLI](https://cli.github.com/) to
verify the build provenance and the signed SPDX 2.3 software bill of materials
against the archive. Set `tag` to the release you selected. Both checks verify
the release workflow and its source tag. A successful check requires access to
GitHub. Earlier prereleases provide the checksum only.

```sh
tag=v0.0.4
repo=GreatSarmad/pqc-fixtures
workflow="$repo/.github/workflows/release.yml"
gh attestation verify ./*.tar.gz --repo "$repo" --signer-workflow "$workflow" --source-ref "refs/tags/$tag"
gh attestation verify ./*.tar.gz --repo "$repo" --signer-workflow "$workflow" --source-ref "refs/tags/$tag" \
  --predicate-type https://spdx.dev/Document/v2.3
```

### Unpack and run

After verification succeeds, install into a directory you own. Keep the CLI
and its sibling `engine/` together. The `export` makes it available in this
terminal. Add the same line to your shell profile for future terminals.

```sh
mkdir -p "$HOME/pqc-fixtures" &&
  tar -xzf ./*.tar.gz -C "$HOME/pqc-fixtures"
export PATH="$HOME/pqc-fixtures:$PATH"
pqc-fixtures engine
```

The diagnostic prints `source:  bundled` and the engine version. A symlink to
the installed CLI also works. On macOS, if Gatekeeper blocks a verified
browser download, clear quarantine on the two installed executables and retry.
See [ADR-013](docs/decisions.md).

```sh
xattr -d com.apple.quarantine "$HOME/pqc-fixtures/pqc-fixtures"
xattr -d com.apple.quarantine "$HOME/pqc-fixtures/engine/openssl"
```

From `v0.0.4`, the archive includes the [demo](docs/demo/README.md). Run it
from any directory. It creates fresh fixtures and prints their location.
Node, a JDK, and PostgreSQL are optional for generation. Install the ones
whose behavior you want to measure.

```sh
"$HOME/pqc-fixtures/demo/run.sh"
```

## Generating fixtures

Choose a fresh output directory for each set. To regenerate one you previously
created with `pqc-fixtures`, add `--force`.

```sh
pqc-fixtures gen --algo ml-dsa-65 --chain 3 --out ./testdata
```

```
generating 3-certificate ML-DSA-65 chain with OpenSSL 3.5.10
  [1/3] root             signature 3,309 B, public key 1,952 B
  [2/3] intermediate-1   signature 3,309 B, public key 1,952 B
  [3/3] leaf             signature 3,309 B, public key 1,952 B
  chain verifies against its own root
  chain is 16,928 B of DER across 3 certificates
wrote 15 files to /path/to/testdata
generated in 126ms
```

The output directory contains, for each certificate in the chain, a private key
and a certificate in the requested encodings, plus a concatenated chain, a
plain-text warning, and a manifest:

```
INSECURE-TEST-root.key.pem            INSECURE-TEST-root.cert.pem
INSECURE-TEST-intermediate-1.key.pem  INSECURE-TEST-intermediate-1.cert.pem
INSECURE-TEST-leaf.key.pem            INSECURE-TEST-leaf.cert.pem
INSECURE-TEST-fullchain.pem           INSECURE-TEST-README.txt
manifest.json                         (…and .der copies of each key and cert)
```

`manifest.json` records every artifact's byte size and SHA-256, the algorithm's
expected size envelope, the exact engine version used, the preset the run came
from (if any), and the resolved request. It is the contract other tools should read; its schema is published by
`pqc-fixtures schema`.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `--out` | *(required)* | Output directory |
| `--algo` | `ml-dsa-65` | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-256f` |
| `--chain` | `3` | Certificates from root to leaf **inclusive** (1–16) |
| `--days` | `30` | Validity in days; capped at 30 so fixtures expire |
| `--formats` | `pem,der` | `pem`, `der`, or both |
| `--seed` | *(none)* | Hex seed for reproducible keys (ML-DSA only) |
| `--sans` | `DNS:localhost,IP:127.0.0.1` | Leaf subject alternative names |
| `--preset` | *(none)* | A named worst-case specification (see below) |
| `--force` | off | Replace a previous pqc-fixtures output directory |
| `--quiet` | off | Suppress progress output |

`--chain 1` produces a single self-signed certificate that is both the trust
anchor and the TLS server certificate; `--chain 2` is root + leaf.

## Worst-case presets

A preset is a complete, named generation request, so you do not have to know
which parameter set is the painful one:

```sh
pqc-fixtures gen --preset worst-case-tls --out ./worst-case-tls
```

| Preset | What it generates | Minimum chain |
|---|---|---|
| `jumbo` | 1 self-signed SLH-DSA-SHA2-256f certificate | 49,920 B |
| `worst-case-tls` | 3 SLH-DSA-SHA2-256f certificates, localhost SANs over IPv4 and IPv6 | 149,760 B |
| `deep-chain` | 10 ML-DSA-87 certificates | 72,190 B |

`jumbo` is the biggest single artifact the standards define — one certificate
carrying a 49,856-byte signature. `worst-case-tls` is the largest chain a TLS
server would realistically present, and drops straight into a local server.
`deep-chain` stresses length rather than size: ten certificates is exactly the
default cap in some TLS stacks.

`pqc-fixtures presets` lists them; `pqc-fixtures presets <name>` explains what
each one is designed to break.

The "minimum chain" column is a floor, not an estimate. It is derived from FIPS
203/204/205 as recorded in the algorithm registry — every certificate embeds at
least its own signature and public key — and every run asserts its real output
against it, so a preset can never quietly understate post-quantum sizes. Real
output is larger: `worst-case-tls` measures about 151 KB of DER in practice.

Presets are versioned data files, not code. Every manifest records the preset
name and version it came from, and whether a flag overrode anything the preset
specified, so a fixture set generated months ago stays interpretable after the
preset itself has moved on. Flags given alongside `--preset` win, and the run
warns when they do.

### Why the artifacts are so obviously unusable

Every generated file is a test fixture by construction, and says so three ways:
an `INSECURE-TEST-` filename prefix, a `PQC-FIXTURES TEST ONLY` distinguished
name in every subject and issuer, and a validity window of at most 30 days.
Nothing generated chains to any real trust store, and the tool refuses to
replace a directory it did not create.

## Why this exists

Post-quantum artifacts are much larger than the RSA and elliptic-curve material
most systems handle today. `pqc-fixtures` will make it easy to test cases such
as:

- parsing ML-DSA and SLH-DSA certificates;
- storing oversized keys, signatures, and certificate chains;
- exercising deep or worst-case TLS chains;
- reproducing size-related failures locally and in CI.

The Go application implements orchestration only. Cryptographic operations are
delegated to a pinned, SHA-256-verified OpenSSL 3.5 build that ships with each
release archive. The released tool runs offline and never falls back silently
to a system OpenSSL installation.

## Build and test

Source builds use the Go version in [go.mod](go.mod) and `make`.

```sh
make lint
make test
make build
bin/pqc-fixtures --help
```

`make test` skips the tests that need a real engine. To run the full suite,
including the acceptance criteria that measure bytes on disk, build the engine
first and use `make test-engine`.

Building the vendored engine requires a native compiler toolchain and downloads
the pinned OpenSSL source once:

```sh
make engine
make verify-engine
PQC_FIXTURES_OPENSSL="$PWD/dist/engine/openssl" bin/pqc-fixtures engine
```

## Supported platforms

Release builds target:

- macOS arm64 (deployment target 14.0, CI on macOS 15);
- Linux x86_64;
- Linux arm64.

Native Windows support is deferred for v1. Windows users should use WSL2.

## Reproducibility contract

The engine version and source checksum are pinned, and every manifest records
the engine that produced it. The generation contract is more precise than
“identical output every time”:

- `--seed` produces byte-identical ML-DSA keys, for every certificate in the
  chain, along with stable serial numbers. ML-DSA takes a 32-byte seed and
  ML-KEM a 64-byte one; the per-certificate sub-seeds are derived from the one
  value you pass;
- certificates keep the same structure and size envelope, but their bytes may
  differ between runs because of validity timestamps and hedged signatures;
- SLH-DSA cannot be seeded through the OpenSSL CLI, so `--seed` is a no-op for
  it and says so on stderr.

Each artifact's `seeded` flag in the manifest reports which of these applies,
per file rather than per run.

## Security and licensing

Please report security-sensitive findings through this repository's
[private vulnerability reporting](https://github.com/GreatSarmad/pqc-fixtures/security/advisories/new)
rather than a public issue.

The Go project is licensed under the [MIT License](LICENSE). Release archives
include the linked Go standard library (BSD-3-Clause) and the bundled OpenSSL engine (Apache-2.0).
See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Architecture and product rationale live in
[docs/design-dossier.md](docs/design-dossier.md), with binding decisions in
[docs/decisions.md](docs/decisions.md).
