#!/usr/bin/env bash
set -euo pipefail

: "${IPINFO_TOKEN:?IPINFO_TOKEN is not set}"

DB_DIR="${DB_DIR:-/var/lib/GeoIP}"
ICLOUD_RELAY_URL="${ICLOUD_RELAY_URL:-https://mask-api.icloud.com/egress-ip-ranges.csv}"
VPN_IPV4_URL="${VPN_IPV4_URL:-https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt}"
VPN_IPV6_URL="${VPN_IPV6_URL:-https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt}"
DATACENTER_IPV4_URL="${DATACENTER_IPV4_URL:-https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt}"
DATACENTER_IPV6_URL="${DATACENTER_IPV6_URL:-https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt}"

mkdir -p "${DB_DIR}"

FAILURES=0

update_ipinfo_mmdb() {
  local db_file="${DB_DIR}/ipinfo_lite.mmdb"
  local etag_file="${DB_DIR}/.ipinfo_lite.mmdb.etag"
  local tmp_file tmp_etag http_code
  tmp_file="$(mktemp "${DB_DIR}/.ipinfo_lite.mmdb.XXXXXX")"
  tmp_etag="${tmp_file}.etag"

  local etag_args=()
  if [[ -f "${db_file}" && -f "${etag_file}" ]]; then
    etag_args=(--etag-compare "${etag_file}")
  fi

  if ! http_code="$(
    curl --silent --show-error --fail --location \
      --proto '=https' --tlsv1.2 \
      --max-filesize 157286400 \
      --retry 3 --retry-delay 5 \
      --connect-timeout 15 --max-time 180 \
      "${etag_args[@]}" \
      --etag-save "${tmp_etag}" \
      --output "${tmp_file}" \
      --write-out '%{http_code}' \
      --config - <<< "url = \"https://ipinfo.io/data/ipinfo_lite.mmdb?token=${IPINFO_TOKEN}\""
  )"; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "Failed to download ipinfo_lite.mmdb." >&2
    return 1
  fi

  if [[ "${http_code}" == "304" ]]; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "IPinfo Lite DB is already up to date (HTTP 304)."
    return 0
  fi

  # Sanity check: non-empty and contains the MaxMind DB metadata marker (within last 128 KB)
  if [[ ! -s "${tmp_file}" ]] || ! tail -c 131072 "${tmp_file}" | LC_ALL=C grep -qa $'\xab\xcd\xefMaxMind\.com'; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "Downloaded ipinfo_lite.mmdb failed MMDB validation; keeping existing database." >&2
    return 1
  fi

  chmod 0644 "${tmp_file}"
  mv -f "${tmp_file}" "${db_file}"
  if [[ -s "${tmp_etag}" ]]; then
    mv -f "${tmp_etag}" "${etag_file}"
  else
    rm -f "${tmp_etag}"
  fi
  echo "Updated ${db_file} ($(stat -c%s "${db_file}") bytes)."
}

update_text_feed() {
  local name="$1"
  local url="$2"
  local filename="$3"
  local pattern="$4"
  local optional="${5:-false}"

  local target="${DB_DIR}/${filename}"
  local etag_file="${DB_DIR}/.${filename}.etag"
  local tmp_file tmp_etag http_code
  tmp_file="$(mktemp "${DB_DIR}/.${filename}.XXXXXX")"
  tmp_etag="${tmp_file}.etag"

  local etag_args=()
  if [[ -f "${target}" && -f "${etag_file}" ]]; then
    etag_args=(--etag-compare "${etag_file}")
  fi

  if ! http_code="$(
    curl --silent --show-error --location \
      --proto '=https' --tlsv1.2 \
      --max-filesize 33554432 \
      --retry 3 --retry-delay 5 \
      --connect-timeout 15 --max-time 120 \
      "${etag_args[@]}" \
      --etag-save "${tmp_etag}" \
      --output "${tmp_file}" \
      --write-out '%{http_code}' \
      "${url}"
  )"; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "Failed to download ${name} (${url})." >&2
    [[ "${optional}" == "true" ]] && return 0 || return 1
  fi

  if [[ "${http_code}" == "304" ]]; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "${name} is already up to date (HTTP 304)."
    return 0
  fi

  if [[ "${http_code}" == "404" && "${optional}" == "true" ]]; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "${name} not published (HTTP 404, optional) — skipping."
    return 0
  fi

  if [[ "${http_code}" != "200" ]]; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "Unexpected HTTP ${http_code} downloading ${name}; keeping existing file." >&2
    [[ "${optional}" == "true" ]] && return 0 || return 1
  fi

  if [[ ! -s "${tmp_file}" ]] || ! head -n 50 "${tmp_file}" | LC_ALL=C grep -Eq "${pattern}"; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "Downloaded ${name} failed content validation; keeping existing file." >&2
    return 1
  fi

  # Guard against poisoned feeds injecting catch-all prefixes (/0../7 IPv4 or /0../15 IPv6)
  if LC_ALL=C grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/0?[0-7]([^0-9]|$)|^[0-9a-fA-F:]+/(0?[0-9]|1[0-5])([^0-9]|$)' "${tmp_file}"; then
    rm -f "${tmp_file}" "${tmp_etag}"
    echo "Downloaded ${name} contains an overly broad CIDR prefix (< /8 IPv4 or < /16 IPv6); rejecting feed." >&2
    return 1
  fi

  chmod 0644 "${tmp_file}"
  mv -f "${tmp_file}" "${target}"
  if [[ -s "${tmp_etag}" ]]; then
    mv -f "${tmp_etag}" "${etag_file}"
  else
    rm -f "${tmp_etag}"
  fi
  echo "Updated ${target} ($(wc -l < "${target}") lines)."
}

update_ipinfo_mmdb || FAILURES=$((FAILURES + 1))
update_text_feed "Apple iCloud Private Relay" "${ICLOUD_RELAY_URL}" "icloud-private-relay.csv" '^[0-9a-fA-F:.]+/[0-9]+,' || FAILURES=$((FAILURES + 1))
update_text_feed "X4BNet VPN IPv4" "${VPN_IPV4_URL}" "vpn-ipv4.txt" '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' || FAILURES=$((FAILURES + 1))
update_text_feed "X4BNet VPN IPv6" "${VPN_IPV6_URL}" "vpn-ipv6.txt" '^[0-9a-fA-F:]+/[0-9]+' "true" || FAILURES=$((FAILURES + 1))
update_text_feed "X4BNet Datacenter IPv4" "${DATACENTER_IPV4_URL}" "datacenter-ipv4.txt" '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' || FAILURES=$((FAILURES + 1))
update_text_feed "X4BNet Datacenter IPv6" "${DATACENTER_IPV6_URL}" "datacenter-ipv6.txt" '^[0-9a-fA-F:]+/[0-9]+' "true" || FAILURES=$((FAILURES + 1))

if [[ "${FAILURES}" -gt 0 ]]; then
  echo "Completed with ${FAILURES} feed update failure(s)." >&2
  exit 1
fi
