package org.b2code.persistence.repository;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.loginhistory.SharedDevicePolicy;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.risk.NetworkIntelProvider;
import org.b2code.risk.RiskFlags;
import org.keycloak.provider.Provider;
import org.keycloak.representations.account.DeviceRepresentation;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;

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

    /**
     * Returns true when an alert email was already recorded for {@code userId} at or after
     * {@code since} from the same {@code ipAddress}, or from the same {@code deviceId} within
     * the same {@code countryCode}. Used to suppress duplicate pre-MFA/retry alert emails.
     */
    default boolean hasRecentAlertEmail(
            String userId,
            String ipAddress,
            byte[] deviceId,
            String countryCode,
            Instant since
    ) {
        return false;
    }

    /**
     * Deletes a previously recorded {@link RiskFlags#PRE_MFA_ATTEMPT} stub row when the
     * authentication session finishes and is replaced by the final completed login record.
     */
    default boolean deletePreMfaRecordById(Long recordId, String userId) {
        return false;
    }

    /**
     * Deletes previously recorded {@link RiskFlags#PRE_MFA_ATTEMPT} stub row(s) matching
     * {@code userId}, whole-second {@code time}, and optional {@code ipAddress} when the
     * authentication session finishes and is replaced by the final completed login record.
     */
    default int deletePreMfaAttempt(String userId, Instant time, String ipAddress) {
        return 0;
    }

    boolean hasCountryBeenUsed(String userId, String countryCode);

    /**
     * Returns true when the user has logged in from {@code countryCode} at or after {@code since}.
     * When {@code since} is {@code null}, checks the entire retained login history.
     */
    default boolean hasCountryBeenUsedSince(String userId, String countryCode, Instant since) {
        return hasCountryBeenUsed(userId, countryCode);
    }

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

    /**
     * Evaluates distinct non-ignored people on {@code deviceId} before and after including
     * {@code currentUserId}, applying person-attribute deduplication (e.g. {@code UGOPersonId})
     * and ignored federation/attribute exclusions.
     */
    default SharedDeviceEvaluation evaluateSharedDeviceForLogin(
            byte[] deviceId,
            String currentUserId,
            SharedDevicePolicy policy,
            SharedDevicePolicy.ResolvedIgnoredFederations ignoredFederations,
            int threshold
    ) {
        int prev = countDistinctUsersForDevice(deviceId, threshold);
        return new SharedDeviceEvaluation(prev, prev);
    }

    /**
     * Sets {@link RiskFlags#SHARED_DEVICE} on any previously recorded rows for {@code deviceId}
     * that do not yet carry the bit (called once when a browser crosses the shared-device threshold).
     */
    default int markDeviceRowsShared(byte[] deviceId) {
        return 0;
    }

    /**
     * Returns a map of lowercase 32-char hex {@code deviceId -> distinct user count} within
     * {@code realmId} for the given batch of device IDs (used to annotate Admin UI pages in one query).
     */
    default Map<String, Long> countDistinctUsersByDeviceIds(String realmId, Collection<byte[]> deviceIds) {
        return countDistinctUsersByDeviceIds(
                realmId,
                deviceIds,
                SharedDevicePolicy.DEFAULT,
                SharedDevicePolicy.ResolvedIgnoredFederations.EMPTY);
    }

    /**
     * Policy-aware variant of {@link #countDistinctUsersByDeviceIds(String, Collection)} that
     * deduplicates accounts sharing the same person attribute and excludes ignored federations/accounts.
     */
    default Map<String, Long> countDistinctUsersByDeviceIds(
            String realmId,
            Collection<byte[]> deviceIds,
            SharedDevicePolicy policy,
            SharedDevicePolicy.ResolvedIgnoredFederations ignoredFederations
    ) {
        return Map.of();
    }

    /**
     * Finds browsers ({@code DEVICE_ID}) used by at least {@code minUsers} distinct users within
     * {@code realmId}, ordered by distinct user count descending, then most recently seen descending.
     */
    default List<SharedDeviceSummary> findSharedDevices(String realmId, int minUsers, int maxResults) {
        return findSharedDevicesPage(
                new SharedDeviceQuery(
                        realmId,
                        minUsers,
                        SharedDeviceQuery.Scope.ALL,
                        SharedDeviceQuery.Sort.USERS,
                        null,
                        null,
                        SharedDevicePolicy.DEFAULT,
                        SharedDevicePolicy.ResolvedIgnoredFederations.EMPTY,
                        0,
                        maxResults),
                null).items();
    }

    /**
     * Paginated, policy-aware query for shared browsers in a realm, including inline user previews
     * and on-campus/external classification.
     */
    default SharedDevicePage findSharedDevicesPage(SharedDeviceQuery query, NetworkIntelProvider networkIntel) {
        return new SharedDevicePage(List.of(), 0L, false);
    }

    /**
     * Returns deduplicated per-account activity for a single {@code deviceId} within {@code realmId},
     * ordered with active (non-ignored) accounts first and most recently seen descending.
     */
    default List<SharedDeviceUserDetail> findUsersForSharedDevice(
            String realmId,
            byte[] deviceId,
            SharedDevicePolicy policy,
            SharedDevicePolicy.ResolvedIgnoredFederations ignoredFederations
    ) {
        return List.of();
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
