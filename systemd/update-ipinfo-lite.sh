#!/usr/bin/env bash
set -euo pipefail

: "${IPINFO_TOKEN:?IPINFO_TOKEN is not set}"

DB_DIR="${DB_DIR:-/var/lib/GeoIP}"
DB_FILE="${DB_DIR}/ipinfo_lite.mmdb"
ETAG_FILE="${DB_DIR}/.ipinfo_lite.mmdb.etag"

mkdir -p "${DB_DIR}"
TMP_FILE="$(mktemp "${DB_DIR}/.ipinfo_lite.mmdb.XXXXXX")"
TMP_ETAG="${TMP_FILE}.etag"
trap 'rm -f "${TMP_FILE}" "${TMP_ETAG}"' EXIT

ETAG_ARGS=()
if [[ -f "${DB_FILE}" && -f "${ETAG_FILE}" ]]; then
  ETAG_ARGS=(--etag-compare "${ETAG_FILE}")
fi

HTTP_CODE="$(
  curl --silent --show-error --fail --location \
    --retry 3 --retry-delay 5 \
    --connect-timeout 15 --max-time 180 \
    "${ETAG_ARGS[@]}" \
    --etag-save "${TMP_ETAG}" \
    --output "${TMP_FILE}" \
    --write-out '%{http_code}' \
    --config - <<< "url = \"https://ipinfo.io/data/ipinfo_lite.mmdb?token=${IPINFO_TOKEN}\""
)"

if [[ "${HTTP_CODE}" == "304" ]]; then
  echo "IPinfo Lite DB is already up to date (HTTP 304)."
  exit 0
fi

# Sanity check: non-empty and contains the MaxMind DB metadata marker (within last 128 KB)
if [[ ! -s "${TMP_FILE}" ]] || ! tail -c 131072 "${TMP_FILE}" | LC_ALL=C grep -qa $'\xab\xcd\xefMaxMind\.com'; then
  echo "Downloaded file failed MMDB validation; keeping existing database." >&2
  exit 1
fi

chmod 0644 "${TMP_FILE}"
mv -f "${TMP_FILE}" "${DB_FILE}"
[[ -s "${TMP_ETAG}" ]] && mv -f "${TMP_ETAG}" "${ETAG_FILE}"
echo "Updated ${DB_FILE} ($(stat -c%s "${DB_FILE}") bytes)."
