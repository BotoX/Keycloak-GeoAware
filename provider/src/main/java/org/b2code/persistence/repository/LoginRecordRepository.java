package org.b2code.persistence.repository;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.risk.RiskFlags;
import org.keycloak.provider.Provider;
import org.keycloak.representations.account.DeviceRepresentation;

import java.time.Instant;
import java.util.List;

public interface LoginRecordRepository extends Provider {

    default LoginRecordEntity recordLogin(
            String userId,
            Instant time,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            boolean emailSent
    ) {
        return recordLogin(userId, time, geoIpInfo, device, rawUserAgent, emailSent, RiskFlags.NONE);
    }

    default LoginRecordEntity recordLogin(
            String userId,
            Instant time,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            boolean emailSent,
            int riskFlags
    ) {
        return recordLogin(userId, time, geoIpInfo, device, rawUserAgent, emailSent, riskFlags, null);
    }

    LoginRecordEntity recordLogin(
            String userId,
            Instant time,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            boolean emailSent,
            int riskFlags,
            byte[] deviceId
    );

    boolean hasCountryBeenUsed(String userId, String countryCode);

    /**
     * Returns true when the user has at least one clean ({@code RISK_FLAGS = 0}) login
     * in {@code countryCode} strictly before {@code beforeTime}. Used to recognize
     * familiar home-roaming/travel countries without trusting recent suspicious logins.
     */
    default boolean hasCleanCountryHistoryBefore(String userId, String countryCode, Instant beforeTime) {
        return false;
    }

    /**
     * Returns true when the user has at least one clean ({@code RISK_FLAGS = 0}) login
     * from {@code asn} in {@code countryCode} strictly before {@code beforeTime}. Used to
     * recognize familiar non-hosting roaming carriers or home academic networks across
     * continents when the device also matches.
     */
    default boolean hasCleanAsnHistoryBefore(String userId, Long asn, String countryCode, Instant beforeTime) {
        return false;
    }

    /**
     * Returns true when the user has at least one clean ({@code RISK_FLAGS = 0}) login
     * from {@code deviceId}. When {@code beforeTime} is non-null, requires a login strictly
     * before {@code beforeTime}.
     */
    default boolean hasCleanDeviceHistoryBefore(String userId, byte[] deviceId, Instant beforeTime) {
        return false;
    }

    /**
     * Counts distinct users seen with {@code deviceId}, capped at {@code maxToCount} so the
     * query stops immediately once the shared-device threshold is reached.
     */
    default int countDistinctUsersForDevice(byte[] deviceId, int maxToCount) {
        return 0;
    }

    List<LoginRecordEntity> findRecentLogins(String userId, Instant since, int maxResults);

    UserLoginSummary summarizeUser(String userId);

    List<LoginRecordEntity> findFiltered(LoginRecordFilter filter, int firstResult, int maxResults);

    /**
     * Keyset-paginated batch query ordered by {@code (time DESC, id DESC)} strictly after the
     * given cursor, used for O(1)-memory streaming CSV exports without OFFSET degradation or drift.
     */
    default List<LoginRecordEntity> findFilteredBatchAfter(
            LoginRecordFilter filter,
            Instant cursorTime,
            Long cursorId,
            int maxResults
    ) {
        return findFiltered(filter, 0, maxResults);
    }

    long countFiltered(LoginRecordFilter filter);

    default long cleanupOldRecords(int hoursToKeep) {
        return cleanupOldRecords(hoursToKeep, true);
    }

    long cleanupOldRecords(int hoursToKeep, boolean pruneOrphans);
}
