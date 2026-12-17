# Keycloak GeoAware (v2)

Streamlined Keycloak extension targeting **Keycloak 26.8.x**, **MariaDB 10.11+**, and **IPinfo Lite `.mmdb`** for login geolocation tracking, network intelligence (VPN / Hosting / Relay), impossible travel detection, step-up MFA conditions, new-location alerts, and Admin Console history inspection.

## Features
- **IPinfo Lite `.mmdb` provider** (`ipinfo-file`): Loads into memory (`FileMode.MEMORY`) with automatic hot-reload when the `.mmdb` file or optional `asn-overrides.csv` (`asn,as_name[,as_domain]`) on disk is updated.
- **Offline Network Intelligence & Impossible Travel** (`geoaware-network-intel` / `file`):
  - Hot-reloads free local feeds from `/var/lib/GeoIP/` (Apple iCloud Private Relay official CSV, `X4BNet/lists_vpn` VPN & Datacenter CIDRs, plus optional custom `bad-asn-list.csv`) + built-in relay ASNs (Cloudflare WARP `AS13335`, Opera Browser VPN `AS205016`), configurable commercial VPN ASNs (default PacketHub / NordVPN `AS147049,AS141039`), and configurable trusted campus/VPN CIDRs & ASNs.
  - Detects physically impossible country jumps (`IMPOSSIBLE_TRAVEL`) using conservative minimum border-to-border country distances and a commercial-jet speed limit (`900 km/h`, `500 km` min distance, `24h` max lookback, 50-login lookback depth), combined with historical familiarity (suppresses regional roaming SIMs `< 3000 km` with clean >24h country history, and suppresses intercontinental `≥ 3000 km` jumps only when both the device **and** the exact non-hosting, non-VPN ASN have clean >24h history in that country) and same-device vs. different-device awareness (relaxes unfamiliar regional `< 1500 km` hops on the exact same browser/User-Agent). Physical campus networks (`trusted-cidrs` / `trusted-asns`) remain valid physical location anchors while institutional VPN pools (`trusted-vpn-cidrs`), privacy relays, residential ignored target countries (default `AT`), and commercial VPNs (tagged `VPN` separately) are excluded. Hosting/VPS/datacenter jumps are never suppressed by familiarity, User-Agent match, or ignored target countries.
- **Stateless Browser-Continuity Cookie (`GEOAWARE_DEVICE`)**:
  - Issues a single anonymous, 128-bit random browser ID signed with Keycloak's internal realm key (`HttpOnly`, `Secure`, `SameSite=None` on HTTPS / `Lax` on HTTP, default 90-day sliding TTL; completely decoupled from MFA bypass).
  - Replaces frozen User-Agent collisions with cryptographic browser matching in impossible-travel detection, survives browser auto-updates, and powers `geoaware-condition-unknown-device`.
  - Automatically detects shared/kiosk browsers (default `>= 2` distinct people on one cookie), tags logins with the `SHARED_DEVICE` bit in `RISK_FLAGS` (backfilling earlier rows once a browser crosses the threshold), supports person deduplication via a configurable user attribute (e.g. `UGOPersonId` so student + employee accounts of the same person count as 1), and supports excluding functional federations (mailboxes, service accounts, rooms, `local`) or per-user boolean attributes.
- **Minimized, normalized database schema**:
  - `geoaware_login` (`BIGINT UNSIGNED` PK, `USER_ID` FK with `ON DELETE CASCADE`, `TIMESTAMP`, `IP_ADDRESS`, `COUNTRY_CODE CHAR(2)`, `ASN` FK, `USER_AGENT_ID` FK, `EMAIL_SENT`, `RISK_FLAGS SMALLINT UNSIGNED` bitmask, `DEVICE_ID BINARY(16)` nullable)
  - `geoaware_user_agent` (deduplicated raw `User-Agent` up to 512 chars via SHA-256 `UA_HASH` + parsed device metadata)
  - `geoaware_asn` (deduplicated 32-bit unsigned `ASN` + `AS_DOMAIN` + `AS_NAME`)
  - Scheduled cleanup task removes expired login records (default 30 days / `720` hours) and prunes unreferenced `geoaware_user_agent` / `geoaware_asn` rows.
- **Authenticators & Event Listener**:
  - `geoaware-login-tracker` (Event listener tracking `LOGIN` events with network classification & impossible travel detection)
  - `geoaware-pre-mfa-tracker` (**GeoAware Pre-MFA Attempt Tracker** — zero-config `REQUIRED` execution placed right after primary username/password authentication and before MFA. Records a `PRE_MFA_ATTEMPT` row whenever primary auth succeeds and the flow pauses for MFA or fails/is denied downstream — even when no alert email is sent or risk flag triggered. Automatically skipped if login completes in the same HTTP request (e.g. Passkey, Trusted Device, no MFA), and atomically replaced by the final completed login row if MFA succeeds so there are zero duplicates)
  - `geoaware-ip` (**GeoAware Action** — pure action execution for conditional flows: `Log` (server log only) and `Notification email (IP)` with optional `Log label`, `Email template`, `Email subject key`, `Email cooldown (minutes)` (default `60`), and `Record pre-MFA alert attempt` (default `true`, coordinates with `geoaware-pre-mfa-tracker` to record a single `PRE_MFA_ATTEMPT` row when an alert email is sent and the flow pauses for MFA). Exposes `${country}`, `${country_de}`, `${country_code}`, `${asn}`, `${as_name}`, `${as_domain}`, `${ip}`, `${browser}`, `${os}`, `${os_name}`, `${os_version}`, `${device_type}`, `${is_mobile}`, `${userAgent}`, `${retention_days}`, `${lookback_days}`, `${is_vpn}`, `${is_hosting}`, `${is_relay}`, `${is_trusted}`, `${is_trusted_vpn}`, `${network_type}`, `${is_impossible_travel}`, `${prev_country}`, `${prev_country_de}`, `${prev_country_code}`, `${travel_seconds}`, `${travel_minutes}`, `${travel_distance_km}`, `${travel_speed_kmh}`, `${travel_same_device}`, `${client_id}`, and `${client_name}` to FreeMarker email templates)
  - `geoaware-condition-unknown-location` (Conditional authenticator with optional `lookbackDays` — `0` uses the full configured retention window — and `negate`)
  - `geoaware-condition-unknown-device` (Step-up MFA conditional authenticator matching browsers without a recognized, non-shared `GEOAWARE_DEVICE` cookie with prior clean login history)
  - `geoaware-condition-impossible-travel` (Step-up MFA conditional authenticator for impossible travel, with optional triggers on commercial VPN or hosting/VPS networks)
  - `geoaware-condition-country` (Step-up MFA conditional authenticator matching logins outside a configurable allowed-country list, e.g. `AT,DE,CH,SI,IT,HU,SK,CZ`)
- **Admin Console UI (`GeoAware` User Tab + Realm-Wide Page)**:
  - **User Tab** (`Users → <user> → GeoAware` via `UiTabProviderFactory`): Summary strip (total logins, clickable countries, alert emails, risk, shared-device, and pre-MFA attempt counts), one-click triage filters (`Impossible travel`, `Email sent`, `Non-AT`, `VPN`, `Hosting / VPS`, `Shared device`, `Pre-MFA attempt`, `Any risk flag`), clickable IP/Country/ASN pivots, clickable `Shared (N)` device badges jumping straight into the realm's Shared devices view, external `ipinfo.io` / `bgp.he.net` links, on-demand matching Keycloak `LOGIN` (or `LOGIN_ERROR` for `PRE_MFA_ATTEMPT` rows) event lookup, page-size sync with Keycloak's `localStorage["pageSize"]`, and full **Export CSV**.
  - **Realm-Wide Page** (`Configure → GeoAware` via `UiPageProviderFactory`) with two native PatternFly tabs:
    - **Logins**: Cross-user search by username/UUID, User Federation / LDAP source (including local non-federated accounts), IP, country, ASN, Device ID, risk flags (`Shared device` + security flags), and alert emails, inline clickable `Shared (N)` badges in the Device column, click-through to each user's GeoAware tab, and realm-wide **Export CSV**.
    - **Shared devices**: Paginated, sortable view of multi-person browsers with inline account previews, **All / On-campus (incl. UniVPN) / External** scope toggle, search, and expandable per-device account breakdown (federation, person ID grouping, login count, first/last seen, alerts, and 1-click **View all logins**).

## Build
```bash
mvn clean package
```
Deploy `provider/target/keycloak-geoaware-shaded.jar` to Keycloak's `providers/` directory.

## Configuration (`keycloak.conf`)
```properties
features=declarative-ui
spi-geoaware-geoip--provider=ipinfo-file
spi-geoaware-geoip--ipinfo-file--db-path=/var/lib/GeoIP
# Optional:
# spi-geoaware-geoip--ipinfo-file--db-name=ipinfo_lite.mmdb
# spi-geoaware-geoip--ipinfo-file--asn-overrides-file=asn-overrides.csv
# spi-geoaware-geoip--ipinfo-file--reload-check-interval-seconds=300
spi-geoaware-login-history--jpa--retention-hours=720
spi-geoaware-login-history--jpa--cleanup-interval-minutes=5
# Optional browser-continuity cookie & shared-device tuning (defaults shown; set days=0 to disable):
# spi-geoaware-login-history--jpa--device-cookie-days=90
# spi-geoaware-login-history--jpa--shared-device-user-threshold=2
# Deduplicate multiple accounts of the same human (e.g. student + employee sharing UGOPersonId):
# spi-geoaware-login-history--jpa--shared-device-person-attribute=UGOPersonId
# Exclude functional federations (component IDs, federation display names, or 'local') from shared-device counting:
# spi-geoaware-login-history--jpa--shared-device-ignored-federations=YoKP-CiqR0-vPcaVT3kQ4w,2e9669b4-8c6f-4bca-b7f7-4bed8d0e706e,fe1d6291-7aed-4e41-9e37-ec14ba7af342,F3pz13GcReqiDyaREaZ6xw
# Optional boolean user attribute (true/1/yes) to exclude individual test/service accounts inside normal federations:
# spi-geoaware-login-history--jpa--shared-device-ignored-attribute=geoawareIgnoreShared

# Optional network intelligence & impossible travel tuning (defaults shown):
# spi-geoaware-network-intel--file--data-path=/var/lib/GeoIP
# Physical campus networks (exempt from VPN/Hosting tags & country MFA, STILL valid AT anchors for impossible travel):
# spi-geoaware-network-intel--file--trusted-cidrs=143.50.0.0/16
# spi-geoaware-network-intel--file--trusted-asns=1114
# Institutional VPN pools (subset of trusted; excluded from impossible travel because users may be physically abroad; counts as On-campus/VPN in Shared devices):
# spi-geoaware-network-intel--file--trusted-vpn-cidrs=10.210.0.0/16,10.214.0.0/16,143.50.16.0/24,143.50.17.0/24,143.50.18.0/24,143.50.33.0/24,143.50.34.0/24,143.50.36.0/24,143.50.50.0/27,143.50.50.32/27,143.50.50.64/27,143.50.50.96/27,143.50.50.128/28,143.50.50.144/28,143.50.50.160/28,143.50.50.176/28,143.50.50.192/27,143.50.67.160/27,143.50.67.224/27,143.50.68.0/24,143.50.69.0/24,143.50.72.0/24,143.50.73.0/24,143.50.74.0/24,143.50.142.0/24,143.50.143.0/24,143.50.144.0/24,143.50.145.0/24
# spi-geoaware-network-intel--file--relay-asns=13335,205016
# spi-geoaware-network-intel--file--vpn-asns=147049,141039
# spi-geoaware-network-intel--file--ignored-target-countries=AT
# spi-geoaware-network-intel--file--impossible-travel-max-lookback-hours=24
# spi-geoaware-network-intel--file--impossible-travel-max-speed-kmh=900
# spi-geoaware-network-intel--file--impossible-travel-min-distance-km=500
# spi-geoaware-network-intel--file--impossible-travel-familiar-country-hours=24
# spi-geoaware-network-intel--file--impossible-travel-familiar-diff-device-min-distance-km=3000
# spi-geoaware-network-intel--file--impossible-travel-same-device-min-distance-km=1500
```

To enable the **GeoAware** tab and realm page UI inside the Admin Console on Keycloak 26.8.x, select **`geoaware-admin`** as the **Admin theme** (under Realm Settings → Themes on the realm admins log into, typically `master`).

## Automatic IPinfo Lite & Network-Intel Feed Updates (`systemd`)
Ready-to-use `systemd` units and an atomic update script live under `systemd/`:
```bash
sudo install -d -o keycloak -g keycloak -m 0755 /var/lib/GeoIP
sudo install -m 0755 systemd/update-ipinfo-lite.sh /usr/local/sbin/update-ipinfo-lite.sh
sudo install -m 0644 systemd/ipinfo-lite-update.service systemd/ipinfo-lite-update.timer /etc/systemd/system/
sudo install -o root -g keycloak -m 0640 systemd/ipinfo-update.env.example /etc/ipinfo-update.env
sudo "$EDITOR" /etc/ipinfo-update.env   # set IPINFO_TOKEN

sudo systemctl daemon-reload
sudo systemctl enable --now ipinfo-lite-update.timer
sudo systemctl start ipinfo-lite-update.service
```
The script downloads and atomically replaces `/var/lib/GeoIP/ipinfo_lite.mmdb` plus the free network-intel feeds (`icloud-private-relay.csv`, `vpn-ipv4.txt`, optional `vpn-ipv6.txt`, `datacenter-ipv4.txt`, and optional `datacenter-ipv6.txt`) using `ETag` conditional requests and content validation, passing `IPINFO_TOKEN` via stdin so it never appears in process listings. GeoAware hot-reloads updated files in memory automatically (default check interval: 5 minutes).

## One-Shot Migration from v1 (`geoaware_login_record`)
Run `migration/migrate-v1-to-v2.sql` once against your MariaDB database before starting Keycloak with the v2 JAR:
```bash
mariadb KeycloakDS < migration/migrate-v1-to-v2.sql
```
Verify `v1_login_count = v2_login_count` in the output, start Keycloak with the v2 JAR, and drop the legacy table (`DROP TABLE geoaware_login_record;`).

Existing v2 databases are automatically upgraded with `RISK_FLAGS` (`geoaware-v2-risk-flags`), realm indexes (`geoaware-v2-realm-indexes`), and `DEVICE_ID` (`geoaware-v2-device-id`, `ALGORITHM=INSTANT` column add + online index on MariaDB 10.11+) via guarded Liquibase changesets.

### Backfilling `RISK_FLAGS` on Existing v2 Data
After running `update-ipinfo-lite.sh` to populate `/var/lib/GeoIP/`, you can backfill historical rows using the standalone Python 3 script (zero external pip dependencies):
```bash
# 1. Dry run (prints counts, top impossible-travel pairs, and sample alerts):
python3 migration/backfill-risk-flags.py \
  --database KeycloakDS_Upgrade \
  --trusted-cidrs 143.50.0.0/16 \
  --trusted-asns 1114 \
  --trusted-vpn-cidrs 10.210.0.0/16,10.214.0.0/16,143.50.16.0/24,143.50.17.0/24,143.50.18.0/24,143.50.33.0/24,143.50.34.0/24,143.50.36.0/24,143.50.50.0/27,143.50.50.32/27,143.50.50.64/27,143.50.50.96/27,143.50.50.128/28,143.50.50.144/28,143.50.50.160/28,143.50.50.176/28,143.50.50.192/27,143.50.67.160/27,143.50.67.224/27,143.50.68.0/24,143.50.69.0/24,143.50.72.0/24,143.50.73.0/24,143.50.74.0/24,143.50.142.0/24,143.50.143.0/24,143.50.144.0/24,143.50.145.0/24 \
  --shared-device-person-attribute UGOPersonId \
  --shared-device-ignored-federations YoKP-CiqR0-vPcaVT3kQ4w,2e9669b4-8c6f-4bca-b7f7-4bed8d0e706e,fe1d6291-7aed-4e41-9e37-ec14ba7af342,F3pz13GcReqiDyaREaZ6xw

# 2. Apply batched updates online (add --apply):
python3 migration/backfill-risk-flags.py --database KeycloakDS --trusted-cidrs 143.50.0.0/16 --trusted-asns 1114 --trusted-vpn-cidrs ... --apply
```

## License
Apache License, Version 2.0 — see [LICENSE](LICENSE).
