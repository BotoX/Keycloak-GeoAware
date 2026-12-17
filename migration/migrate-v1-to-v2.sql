-- =============================================================================
-- Keycloak-GeoAware One-Shot Database Migration: v1 -> v2 (MariaDB 10.11+)
-- =============================================================================
-- Purpose:
--   Migrates existing data from the legacy single-table `geoaware_login_record`
--   into the minimized, normalized v2 schema:
--     - `geoaware_user_agent` (deduplicated raw User-Agent + parsed device info)
--     - `geoaware_asn`        (deduplicated ASN + AS domain + AS name)
--     - `geoaware_login`      (compact per-login records with BIGINT UNSIGNED PK)
--
-- Usage:
--   1. Stop Keycloak (or ensure no writes to `geoaware_login_record` occur).
--   2. Back up `KeycloakDS` before running.
--   3. Execute this script once against `KeycloakDS`:
--        mariadb KeycloakDS < migration/migrate-v1-to-v2.sql
--   4. Verify the printed row counts match (`v1_count = v2_count`).
--   5. Deploy the new `keycloak-geoaware-shaded.jar` and start Keycloak
--      (Liquibase will detect `geoaware_login` exists and mark `geoaware-v2-init`
--      as ran automatically).
--   6. Once satisfied, drop the legacy table:
--        DROP TABLE geoaware_login_record;
-- =============================================================================

SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';
SET time_zone = '+00:00';

-- -----------------------------------------------------------------------------
-- 1. Create normalized v2 tables
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS `geoaware_user_agent` (
  `ID` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `UA_HASH` binary(32) NOT NULL,
  `USER_AGENT` varchar(512) DEFAULT NULL,
  `DEVICE_OS` varchar(50) DEFAULT NULL,
  `DEVICE_OS_VERSION` varchar(20) DEFAULT NULL,
  `DEVICE_BROWSER` varchar(50) DEFAULT NULL,
  `DEVICE_TYPE` varchar(100) DEFAULT NULL,
  `DEVICE_IS_MOBILE` tinyint(1) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `uk_geoaware_user_agent_hash` (`UA_HASH`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;

CREATE TABLE IF NOT EXISTS `geoaware_asn` (
  `ASN` int(10) unsigned NOT NULL,
  `AS_DOMAIN` varchar(100) DEFAULT NULL,
  `AS_NAME` varchar(100) DEFAULT NULL,
  PRIMARY KEY (`ASN`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;

CREATE TABLE IF NOT EXISTS `geoaware_login` (
  `ID` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `USER_ID` varchar(36) NOT NULL,
  `TIMESTAMP` datetime NOT NULL,
  `IP_ADDRESS` varchar(45) NOT NULL,
  `COUNTRY_CODE` char(2) DEFAULT NULL,
  `ASN` int(10) unsigned DEFAULT NULL,
  `USER_AGENT_ID` int(10) unsigned DEFAULT NULL,
  `EMAIL_SENT` tinyint(1) NOT NULL DEFAULT 0,
  `RISK_FLAGS` smallint(5) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (`ID`),
  KEY `idx_geoaware_login_user_time` (`USER_ID`, `TIMESTAMP`),
  KEY `idx_geoaware_login_user_country` (`USER_ID`, `COUNTRY_CODE`),
  KEY `idx_geoaware_login_time` (`TIMESTAMP`),
  KEY `idx_geoaware_login_risk_time` (`RISK_FLAGS`, `TIMESTAMP`),
  KEY `idx_geoaware_login_email_time` (`EMAIL_SENT`, `TIMESTAMP`),
  KEY `idx_geoaware_login_ip_time` (`IP_ADDRESS`, `TIMESTAMP`),
  KEY `idx_geoaware_login_country_time` (`COUNTRY_CODE`, `TIMESTAMP`),
  KEY `fk_geoaware_login_asn` (`ASN`),
  KEY `fk_geoaware_login_user_agent` (`USER_AGENT_ID`),
  CONSTRAINT `fk_geoaware_login_user_id` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`) ON DELETE CASCADE,
  CONSTRAINT `fk_geoaware_login_asn` FOREIGN KEY (`ASN`) REFERENCES `geoaware_asn` (`ASN`) ON DELETE SET NULL,
  CONSTRAINT `fk_geoaware_login_user_agent` FOREIGN KEY (`USER_AGENT_ID`) REFERENCES `geoaware_user_agent` (`ID`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;

-- -----------------------------------------------------------------------------
-- 2. Populate deduplicated lookup tables and migrate login records
-- -----------------------------------------------------------------------------

START TRANSACTION;

-- 2a. Deduplicate ASN entries (supports full 32-bit unsigned ASNs)
INSERT IGNORE INTO `geoaware_asn` (`ASN`, `AS_DOMAIN`, `AS_NAME`)
SELECT
  CAST(SUBSTRING(UPPER(TRIM(`ASN`)), 3) AS UNSIGNED) AS `asn_num`,
  MAX(NULLIF(TRIM(`AS_DOMAIN`), '')) AS `as_domain`,
  MAX(NULLIF(TRIM(`AS_NAME`), '')) AS `as_name`
FROM `geoaware_login_record`
WHERE `ASN` IS NOT NULL
  AND UPPER(TRIM(`ASN`)) REGEXP '^AS[0-9]+$'
  AND CAST(SUBSTRING(UPPER(TRIM(`ASN`)), 3) AS UNSIGNED) <= 4294967295
GROUP BY `asn_num`;

-- 2b. Deduplicate device tuples into `geoaware_user_agent`
--     Legacy v1 records have no raw User-Agent string, so USER_AGENT is NULL
--     and UA_HASH matches UserAgentEntity.computeHash(null, os, osVersion, browser, deviceType, isMobile).
INSERT IGNORE INTO `geoaware_user_agent` (
  `UA_HASH`,
  `USER_AGENT`,
  `DEVICE_OS`,
  `DEVICE_OS_VERSION`,
  `DEVICE_BROWSER`,
  `DEVICE_TYPE`,
  `DEVICE_IS_MOBILE`
)
SELECT DISTINCT
  UNHEX(SHA2(CONCAT_WS(CHAR(0 USING utf8mb4),
    'v1',
    COALESCE(`DEVICE_OS`, ''),
    COALESCE(`DEVICE_OS_VERSION`, ''),
    COALESCE(`DEVICE_BROWSER`, ''),
    COALESCE(`DEVICE_TYPE`, ''),
    COALESCE(CAST(`DEVICE_IS_MOBILE` AS CHAR), '')
  ), 256)) AS `ua_hash`,
  NULL AS `user_agent`,
  `DEVICE_OS`,
  `DEVICE_OS_VERSION`,
  `DEVICE_BROWSER`,
  `DEVICE_TYPE`,
  `DEVICE_IS_MOBILE`
FROM `geoaware_login_record`
WHERE `DEVICE_OS` IS NOT NULL
   OR `DEVICE_OS_VERSION` IS NOT NULL
   OR `DEVICE_BROWSER` IS NOT NULL
   OR `DEVICE_TYPE` IS NOT NULL
   OR `DEVICE_IS_MOBILE` IS NOT NULL;

-- 2c. Migrate login records ordered chronologically for sequential InnoDB PK clustering
INSERT INTO `geoaware_login` (
  `USER_ID`,
  `TIMESTAMP`,
  `IP_ADDRESS`,
  `COUNTRY_CODE`,
  `ASN`,
  `USER_AGENT_ID`
)
SELECT
  r.`USER_ID`,
  r.`TIMESTAMP`,
  r.`IP_ADDRESS`,
  NULLIF(UPPER(TRIM(r.`COUNTRY_CODE`)), ''),
  CASE
    WHEN r.`ASN` IS NOT NULL
     AND UPPER(TRIM(r.`ASN`)) REGEXP '^AS[0-9]+$'
     AND CAST(SUBSTRING(UPPER(TRIM(r.`ASN`)), 3) AS UNSIGNED) <= 4294967295
    THEN CAST(SUBSTRING(UPPER(TRIM(r.`ASN`)), 3) AS UNSIGNED)
    ELSE NULL
  END,
  ua.`ID`
FROM `geoaware_login_record` r
LEFT JOIN `geoaware_user_agent` ua
  ON ua.`UA_HASH` = UNHEX(SHA2(CONCAT_WS(CHAR(0 USING utf8mb4),
    'v1',
    COALESCE(r.`DEVICE_OS`, ''),
    COALESCE(r.`DEVICE_OS_VERSION`, ''),
    COALESCE(r.`DEVICE_BROWSER`, ''),
    COALESCE(r.`DEVICE_TYPE`, ''),
    COALESCE(CAST(r.`DEVICE_IS_MOBILE` AS CHAR), '')
  ), 256))
  AND (
    r.`DEVICE_OS` IS NOT NULL
    OR r.`DEVICE_OS_VERSION` IS NOT NULL
    OR r.`DEVICE_BROWSER` IS NOT NULL
    OR r.`DEVICE_TYPE` IS NOT NULL
    OR r.`DEVICE_IS_MOBILE` IS NOT NULL
  )
ORDER BY r.`TIMESTAMP` ASC;

-- -----------------------------------------------------------------------------
-- 3. Remove legacy v1 Liquibase changelog entries
-- -----------------------------------------------------------------------------

DELETE FROM `DATABASECHANGELOG`
WHERE `AUTHOR` = 'BenLad17'
  AND `FILENAME` LIKE 'META-INF/db/changelog/%';

COMMIT;

-- -----------------------------------------------------------------------------
-- 4. Verification summary
-- -----------------------------------------------------------------------------

SELECT
  (SELECT COUNT(*) FROM `geoaware_login_record`) AS `v1_login_count`,
  (SELECT COUNT(*) FROM `geoaware_login`)        AS `v2_login_count`,
  (SELECT COUNT(*) FROM `geoaware_user_agent`)   AS `deduped_user_agents`,
  (SELECT COUNT(*) FROM `geoaware_asn`)          AS `deduped_asns`;

-- -----------------------------------------------------------------------------
-- 5. After verifying `v1_login_count = v2_login_count`, drop the legacy table:
-- -----------------------------------------------------------------------------
-- DROP TABLE `geoaware_login_record`;
