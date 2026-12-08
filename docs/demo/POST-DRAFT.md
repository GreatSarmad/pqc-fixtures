# DRAFT — blog post

**Status:** Draft for the maintainer. Use the transcript from the release being announced.

**Working title:** A three-certificate post-quantum chain meets a 16 KB HTTP header limit

## Opening

> Our three-certificate ML-DSA-65 chain was 23,088 bytes of PEM. When we URL-encoded it for one HTTP request header, its value alone took about 25 KB. Node’s default budget for all request headers was 16,384 bytes. The server returned HTTP 431 before our application handler ran.

## Section 1 — Node, the header path

| Fixture | Example PEM size | Approximate header value | HTTP response |
|---|---:|---:|---|
| RSA-2048 leaf | 1,070 B | 1.2 KB | 200 |
| ML-DSA-65 leaf | 7,753 B | 8.5 KB | 200 |
| ML-DSA-65 chain of three | 23,088 B | 25 KB | 431 |
| SLH-DSA-SHA2-256f leaf | 68,248 B | 74 KB | 431 or connection closed before a status arrives |

This models a proxy configured to forward the given PEM. A single ML-DSA-65 leaf fit. Forwarding the full chain exceeded the same budget. Quote the release transcript for exact values because escaping fresh signatures changes the byte count.

## Section 2 — Node, the TLS path (measured, quotable)

The nuance that makes the post trustworthy rather than alarmist: Node 25.6.0
links OpenSSL 3.5.5, and ML-DSA works. Handshake completes, chain verifies,
`TLS_AES_256_GCM_SHA384`. The post should say so plainly — most of this is
going to work.

Then SLH-DSA: `ERR_SSL_UNKNOWN_CERTIFICATE_TYPE`, thrown by
`tls.createSecureContext` before `listen()`. The server does not fail to
handshake; it fails to start. "Does your runtime support post-quantum
certificates" turns out not to be one question.

## Section 3 — Java (measured on Temurin 21)

The size probe parses the chain and counts the bytes in a TLS 1.3 Certificate message, including the fixture root. JDK 21 uses a 32,768-byte default message budget and a ten-certificate limit.

| Chain | Certificates | Calculated message | JDK 21 default |
|---|---:|---:|---|
| ML-DSA-65 | 3 | 16,947 B | fits |
| worst-case-tls | 3 | 150,930 B | exceeds byte budget |
| deep-chain | 10 | 76,133 B | exceeds byte budget, reaches count limit |

From JDK 22 the default server-side inbound count is eight, so the deep chain also exceeds the count in that direction. Quote the JDK version with the result. The probe measures message size and parses certificates; it makes no Java TLS connection.

## Section 4 — PostgreSQL (measured on 17)

An ML-DSA-65 chain is 23,087 bytes. Two failures, one boring and one
interesting.

The boring one: `INSERT` into `varchar(4096)` → `value too long for type
character varying(4096)`, 18,991 bytes over. Nobody chose 4096 by measuring a
certificate; they chose it when every certificate they had was 1 KB.

The interesting one: `CREATE INDEX` on a `text` column holding the chain →
`index row requires 23104 bytes, maximum size is 8191`. Indexing a certificate
column is a reasonable thing to have done, and it silently stops being
possible.

End with the fix, so readers leave with a change to make rather than only a
fear: PostgreSQL accepts an index on the 32-byte SHA-256 fingerprint stored alongside the PEM.

## Closing

The honest summary is not "post-quantum breaks everything". It is:

- Most things work. ML-DSA over TLS mostly just works today.
- The things that break are size limits in non-crypto code: header budgets,
  handshake-message caps, column widths, index row limits.
- They break with errors that never name the cause.
- All of them are findable *before* you migrate, in an afternoon, with
  certificates of the right size.

Then the tool, in one paragraph and one command — not a pitch:

```bash
pqc-fixtures gen --algo ml-dsa-65 --chain 3 --out ./testdata
```

## Before publishing

- Check the tagged release transcript and quote the runtime versions with the measurements.
- Link the published download and include the bundled `demo/run.sh` command.
- Describe the release as a prerelease and link the macOS install instructions.
