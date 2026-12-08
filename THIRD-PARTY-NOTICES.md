# Third-party notices

## Go standard library

The CLI statically links the Go standard library. Each archive includes the
Go authors’ copyright notice, redistribution conditions, and disclaimer in
`GO-LICENSE.txt`. The SBOM records the toolchain version used for the binary.
The standard library is distributed under the [BSD 3-Clause license](https://go.dev/LICENSE).

## OpenSSL

Release archives for `pqc-fixtures` include a statically built OpenSSL engine.
The exact version and source checksum are recorded in
[`scripts/openssl-pin.env`](scripts/openssl-pin.env).

- Project: OpenSSL
- Copyright: The OpenSSL Project Authors
- License: Apache License 2.0
- Source: <https://github.com/openssl/openssl>

Each release archive ships the complete OpenSSL license text as
`engine/LICENSE.txt`. The pinned OpenSSL 3.5.10 source distribution contains no
upstream `NOTICE` file to reproduce.

`pqc-fixtures` invokes this engine as a subprocess and does not implement or
modify OpenSSL's cryptographic primitives.
