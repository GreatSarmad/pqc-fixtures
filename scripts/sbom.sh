#!/usr/bin/env bash
#
# Write an SPDX 2.3 JSON SBOM for one release archive (ADR-014).
#
# The SBOM records the archive and executable checksums and names:
#   - the pqc-fixtures binary (this Go module, which has zero dependencies -
#     ADR-010 - so its only linked-in code is the Go standard library);
#   - the Go standard library it was statically linked with;
#   - the vendored OpenSSL engine, built from the pinned, SHA-256-verified
#     source tarball in scripts/openssl-pin.env.
#
# The script refuses to run if the module ever gains a dependency: an SBOM that
# silently omitted one would be worse than no SBOM.
#
# Usage:
#   scripts/sbom.sh --version VERSION --platform PLATFORM \
#     --archive PATH.tar.gz --binary PATH --engine PATH --out PATH.spdx.json
#
# Requires: go, jq, and sha256sum or shasum.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=./openssl-pin.env
source "${repo_root}/scripts/openssl-pin.env"

version="" platform="" archive="" binary="" engine="" out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version="$2"; shift 2 ;;
    --platform) platform="$2"; shift 2 ;;
    --archive) archive="$2"; shift 2 ;;
    --binary) binary="$2"; shift 2 ;;
    --engine) engine="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
for v in version platform archive binary engine out; do
  if [ -z "${!v}" ]; then echo "missing --${v}" >&2; exit 2; fi
done
for f in "${archive}" "${binary}" "${engine}"; do
  if [ ! -f "${f}" ]; then echo "no such file: ${f}" >&2; exit 1; fi
done

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

module="$(cd "${repo_root}" && go list -m)"
modules="$(cd "${repo_root}" && go list -m all | wc -l | tr -d ' ')"
if [ "${modules}" != "1" ]; then
  echo "go.mod now has dependencies (go list -m all: ${modules} lines)." >&2
  echo "Teach scripts/sbom.sh to list them before shipping an SBOM." >&2
  exit 1
fi
# Read the toolchain that built this binary, including when packaging later.
go_version="$(go version -m "${binary}" | awk 'NR == 1 {print $NF}')"
case "${go_version}" in
  go[0-9]*) go_version="${go_version#go}" ;;
  *) echo "cannot read the Go version from ${binary}" >&2; exit 1 ;;
esac

repo_url="https://github.com/GreatSarmad/pqc-fixtures"
archive_name="$(basename "${archive}")"
archive_sha="$(sha256 "${archive}")"

jq -n \
  --arg version "${version}" \
  --arg platform "${platform}" \
  --arg archive_name "${archive_name}" \
  --arg archive_sha "${archive_sha}" \
  --arg binary_sha "$(sha256 "${binary}")" \
  --arg engine_sha "$(sha256 "${engine}")" \
  --arg module "${module}" \
  --arg go_version "${go_version}" \
  --arg openssl_version "${OPENSSL_VERSION}" \
  --arg openssl_source_sha "${OPENSSL_SHA256}" \
  --arg repo_url "${repo_url}" \
  --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: $archive_name,
    documentNamespace: "\($repo_url)/sbom/\($version)/\($platform)/\($archive_sha)",
    creationInfo: {
      created: $created,
      creators: ["Tool: pqc-fixtures scripts/sbom.sh"]
    },
    documentDescribes: ["SPDXRef-Archive"],
    packages: [
      {
        SPDXID: "SPDXRef-Archive",
        name: "pqc-fixtures",
        versionInfo: $version,
        packageFileName: $archive_name,
        downloadLocation: "\($repo_url)/releases/download/\($version)/\($archive_name)",
        filesAnalyzed: false,
        checksums: [{algorithm: "SHA256", checksumValue: $archive_sha}],
        licenseConcluded: "MIT AND Apache-2.0 AND BSD-3-Clause",
        licenseDeclared: "MIT AND Apache-2.0 AND BSD-3-Clause",
        copyrightText: "NOASSERTION",
        primaryPackagePurpose: "ARCHIVE",
        comment: "Release archive for \($platform): the pqc-fixtures binary plus the vendored OpenSSL engine under engine/."
      },
      {
        SPDXID: "SPDXRef-Binary",
        name: $module,
        versionInfo: $version,
        packageFileName: "pqc-fixtures",
        downloadLocation: "git+\($repo_url).git@\($version)",
        filesAnalyzed: false,
        checksums: [{algorithm: "SHA256", checksumValue: $binary_sha}],
        licenseConcluded: "MIT AND BSD-3-Clause",
        licenseDeclared: "MIT",
        copyrightText: "NOASSERTION",
        primaryPackagePurpose: "APPLICATION",
        externalRefs: [{
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: "pkg:golang/\($module)@\($version)"
        }],
        comment: "Statically linked, CGO disabled. The module has no dependencies (ADR-010)."
      },
      {
        SPDXID: "SPDXRef-GoStdlib",
        name: "stdlib",
        versionInfo: $go_version,
        supplier: "Organization: Go Authors",
        downloadLocation: "https://go.dev/dl/",
        filesAnalyzed: false,
        licenseConcluded: "BSD-3-Clause",
        licenseDeclared: "BSD-3-Clause",
        copyrightText: "NOASSERTION",
        primaryPackagePurpose: "LIBRARY",
        externalRefs: [{
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: "pkg:golang/stdlib@\($go_version)"
        }]
      },
      {
        SPDXID: "SPDXRef-OpenSSL",
        name: "openssl",
        versionInfo: $openssl_version,
        supplier: "Organization: OpenSSL Foundation",
        packageFileName: "engine/openssl",
        downloadLocation: "https://github.com/openssl/openssl/releases/download/openssl-\($openssl_version)/openssl-\($openssl_version).tar.gz",
        filesAnalyzed: false,
        checksums: [{algorithm: "SHA256", checksumValue: $engine_sha}],
        sourceInfo: "Built from openssl-\($openssl_version).tar.gz, SHA-256 \($openssl_source_sha), verified before extraction; static (no-shared), see docs/engine-build-notes.md.",
        licenseConcluded: "Apache-2.0",
        licenseDeclared: "Apache-2.0",
        copyrightText: "Copyright The OpenSSL Project Authors",
        primaryPackagePurpose: "APPLICATION",
        externalRefs: [
          {
            referenceCategory: "PACKAGE-MANAGER",
            referenceType: "purl",
            referenceLocator: "pkg:github/openssl/openssl@openssl-\($openssl_version)"
          },
          {
            referenceCategory: "SECURITY",
            referenceType: "cpe23Type",
            referenceLocator: "cpe:2.3:a:openssl:openssl:\($openssl_version):*:*:*:*:*:*:*"
          }
        ],
        comment: "The checksum is of the built engine executable shipped in this archive; sourceInfo records the source tarball digest."
      }
    ],
    relationships: [
      {spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: "SPDXRef-Archive"},
      {spdxElementId: "SPDXRef-Archive", relationshipType: "CONTAINS", relatedSpdxElement: "SPDXRef-Binary"},
      {spdxElementId: "SPDXRef-Archive", relationshipType: "CONTAINS", relatedSpdxElement: "SPDXRef-OpenSSL"},
      {spdxElementId: "SPDXRef-Binary", relationshipType: "STATIC_LINK", relatedSpdxElement: "SPDXRef-GoStdlib"},
      {spdxElementId: "SPDXRef-Binary", relationshipType: "DEPENDS_ON", relatedSpdxElement: "SPDXRef-OpenSSL"}
    ]
  }' > "${out}"

echo "wrote ${out}"
