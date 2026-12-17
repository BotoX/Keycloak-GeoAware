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

    LoginRecordEntity recordLogin(
            String userId,
            Instant time,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            boolean emailSent,
            int riskFlags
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

    List<LoginRecordEntity> findRecentLogins(String userId, Instant since, int maxResults);

    UserLoginSummary summarizeUser(String userId);

    List<LoginRecordEntity> findFiltered(LoginRecordFilter filter, int firstResult, int maxResults);

    long countFiltered(LoginRecordFilter filter);

    long cleanupOldRecords(int hoursToKeep);
}
