package org.b2code.persistence.repository;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.keycloak.provider.Provider;
import org.keycloak.representations.account.DeviceRepresentation;

import java.time.Instant;
import java.util.List;

public interface LoginRecordRepository extends Provider {

    LoginRecordEntity recordLogin(
            String userId,
            Instant time,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            boolean emailSent
    );

    boolean hasCountryBeenUsed(String userId, String countryCode);

    List<LoginRecordEntity> findFiltered(LoginRecordFilter filter, int firstResult, int maxResults);

    long countFiltered(LoginRecordFilter filter);

    long cleanupOldRecords(int hoursToKeep);
}
