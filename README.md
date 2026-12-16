# Keycloak GeoAware (v2)

Streamlined Keycloak extension targeting **Keycloak 26.8.x**, **MariaDB 10.11+**, and **IPinfo Lite `.mmdb`** for login geolocation tracking, new-location alerts, and Admin Console history inspection.

## Features
- **IPinfo Lite `.mmdb` provider** (`ipinfo-file`): Loads into memory (`FileMode.MEMORY`) with automatic hot-reload when the `.mmdb` file on disk is updated.
- **Minimized, normalized database schema**:
  - `geoaware_login` (`BIGINT UNSIGNED` PK, `USER_ID` FK with `ON DELETE CASCADE`, `TIMESTAMP`, `IP_ADDRESS`, `COUNTRY_CODE CHAR(2)`, `ASN` FK, `USER_AGENT_ID` FK, `EMAIL_SENT`)
  - `geoaware_user_agent` (deduplicated raw `User-Agent` up to 512 chars via SHA-256 `UA_HASH` + parsed device metadata)
  - `geoaware_asn` (deduplicated 32-bit unsigned `ASN` + `AS_DOMAIN` + `AS_NAME`)
  - Scheduled cleanup task removes expired login records (default 30 days / `720` hours) and prunes unreferenced `geoaware_user_agent` / `geoaware_asn` rows.
- **Authenticators & Event Listener** (drop-in provider IDs):
  - `geoaware-login-tracker` (Event listener tracking `LOGIN` events)
  - `geoaware-ip` (`Unknown location` / `Always` / `Never` condition; `Log` and `Notification email (IP)` actions)
  - `geoaware-condition-unknown-location` (Conditional authenticator with optional `negate`)
- **Admin Console User Tab (`GeoAware`)**:
  - Registered under `Users → <user> → GeoAware` via Keycloak's Declarative UI SPI (`UiTabProviderFactory`).
  - Backed by `AdminRealmResourceProvider` (`/admin/realms/{realm}/geoaware/users/{userId}/logins` & `/admin/realms/{realm}/geoaware/logins`).
  - Rendered with PatternFly 5 (`geoaware-admin` theme inheriting `keycloak.v2`) via the reusable `<geoaware-user-logins>` Web Component (filtering, active chips, server-side pagination, warning row highlight for sent alert emails, expandable details with on-demand matching Keycloak `LOGIN` event lookup).

## Build
```bash
mvn clean package
```
Deploy `provider/target/keycloak-geoaware-shaded.jar` to Keycloak's `providers/` directory.

## Configuration (`keycloak.conf`)
```properties
features=declarative-ui
spi-geoaware-geoip--provider=ipinfo-file
spi-geoaware-geoip--ipinfo-file--db-path=/opt/keycloak/data/geoaware
# Optional:
# spi-geoaware-geoip--ipinfo-file--db-name=ipinfo_lite.mmdb
# spi-geoaware-geoip--ipinfo-file--reload-check-interval-seconds=300
spi-geoaware-login-history--jpa--retention-hours=720
spi-geoaware-login-history--jpa--cleanup-interval-minutes=5
```

To enable the **GeoAware** tab UI inside the Admin Console on Keycloak 26.8.x, select **`geoaware-admin`** as the **Admin theme** (under Realm Settings → Themes on the realm admins log into, typically `master`).

## Automatic IPinfo Lite Database Updates (`systemd`)
Ready-to-use `systemd` units and an atomic update script live under `systemd/`:
```bash
sudo install -m 0755 systemd/update-ipinfo-lite.sh /usr/local/sbin/update-ipinfo-lite.sh
sudo install -m 0644 systemd/ipinfo-lite-update.service systemd/ipinfo-lite-update.timer /etc/systemd/system/
sudo install -m 0600 systemd/ipinfo-update.env.example /etc/ipinfo-update.env
sudo "$EDITOR" /etc/ipinfo-update.env   # set IPINFO_TOKEN

sudo systemctl daemon-reload
sudo systemctl enable --now ipinfo-lite-update.timer
sudo systemctl start ipinfo-lite-update.service
```
The script uses `ETag` conditional requests, validates the MMDB metadata marker before replacing `/var/lib/GeoIP/ipinfo_lite.mmdb` atomically, and passes the token to `curl` via stdin so it never appears in process listings. GeoAware hot-reloads the updated file in memory automatically (default check interval: 5 minutes).

## One-Shot Migration from v1 (`geoaware_login_record`)
Run `migration/migrate-v1-to-v2.sql` once against your MariaDB database before starting Keycloak with the v2 JAR:
```bash
mariadb KeycloakDS < migration/migrate-v1-to-v2.sql
```
Verify `v1_login_count = v2_login_count` in the output, start Keycloak with the v2 JAR, and drop the legacy table (`DROP TABLE geoaware_login_record;`).

## License
Apache License, Version 2.0 — see [LICENSE](LICENSE).
