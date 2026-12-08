# Reproduce the certificate-size demo

The demo generates test-only X.509 certificates, then measures how your
installed runtimes handle them. Fixture generation works with the bundled
OpenSSL engine. The probes print their runtime versions or a reason for
skipping.

## Run it

From the unpacked release directory (v0.0.4 onward):

```sh
./demo/run.sh
```

From a source checkout, build the CLI and its pinned engine first:

```sh
make build && make engine
docs/demo/run.sh
```

The script prints the fixture directory and keeps it for inspection. Each run
gets a new temporary directory. To choose the destination, pass a new or
empty directory, e.g. `./demo/run.sh "./my first run"`.

| Probe | What it needs |
|---|---|
| HTTP headers and TLS | Node.js. CI uses Node 22. Both servers bind to loopback. |
| TLS certificate-message size | JDK 11 or newer. CI uses Temurin 21. |
| Column and index sizes | `psql` and a reachable PostgreSQL database. CI uses PostgreSQL 17. The role needs permission to create temporary tables. |

The database probe uses the usual `PGHOST`, `PGPORT`, `PGDATABASE`, and
`PGUSER` connection settings. Its test table lives only in the current
session. Standard PostgreSQL functions compute the fingerprint.

A `FAIL` row records a measured limit. An unexpected probe error stops the
script with a nonzero exit status. For a run with every runtime installed,
open a completed [Demo probes workflow](https://github.com/GreatSarmad/pqc-fixtures/actions/workflows/demo.yml)
and read the **Run the probes** log or download `demo-transcript`. You can
also run that workflow in a fork.

## What to compare

### Node HTTP/1.1

The probe URL-encodes a PEM file into one request header. This models a proxy
configured to forward that file. A proxy may forward a leaf, a chain, or no
certificate according to its configuration. Node's default header budget is
16,384 bytes for all request headers combined. The probe uses the stock HTTP
server and prints the response that reached the client. [Node HTTP documentation](https://nodejs.org/api/http.html#event-clienterror)

| Fixture | Example PEM bytes | Approximate header value | Stock result |
|---|---:|---:|---|
| RSA-2048 leaf | 1,070 | 1.2 KB | HTTP 200 |
| ML-DSA-65 leaf | 7,753 | 8.5 KB | HTTP 200 |
| ML-DSA-65 chain of three | 23,088 | 25 KB | HTTP 431 |
| SLH-DSA-SHA2-256f leaf | 68,248 | 74 KB | rejected, HTTP 431 or connection reset |

Keys, signatures and validity times are generated afresh. Escaping characters
such as `+` and `/` changes the exact encoded byte count. Compare your printed
sizes with the reported limit.
For the larger request the connection can close while bytes are still in
flight. The probe reports whether the client actually received a status.

### Node TLS

On Node 25.6.0 with its built-in OpenSSL 3.5.5, the ML-DSA-65 handshake
completed and verified against the fixture root. That runtime rejected the
SLH-DSA identity when creating the server TLS context. The transcript prints
the TLS result for the Node build you actually use.

### Java

The probe parses each PEM chain and calculates the TLS 1.3 Certificate
message size with empty per-certificate extensions. It includes every
certificate in the fixture, including the root. Deployed peers can send a
shorter chain. This is a size calculation, not a live Java TLS handshake.

| Fixture | Certificates | Example message | Against the 32,768 B default |
|---|---:|---:|---|
| ML-DSA-65 | 3 | 16,947 B | fits |
| `worst-case-tls` | 3 | 150,930 B | exceeds |
| `deep-chain` | 10 | 76,133 B | exceeds |

OpenJDK 21 uses a default limit of ten certificates in either direction.
The deep chain reaches that count exactly. From JDK 22, the default inbound
limits are eight on the server and ten on the client. The probe reads
overrides from the running JVM. [OpenJDK change](https://bugs.openjdk.org/browse/JDK-8313236)

### PostgreSQL

In the three-certificate example, `psql` receives 23,087 ASCII bytes of PEM
after the shell removes the final newline. On PostgreSQL 17:

| Operation on a temporary table | Observed result |
|---|---|
| Store the chain in an intentionally constrained `varchar(4096)` | Rejected, SQLSTATE `22001` |
| Store it in `text` and compute a 32-byte SHA-256 fingerprint | Accepted |
| Create a B-tree index on the full PEM | Rejected, SQLSTATE `54000` |
| Index the stored fingerprint | Accepted |

The column width is an example schema choice. The precise index-size
diagnostic depends on the PostgreSQL build, page size and stored value.
