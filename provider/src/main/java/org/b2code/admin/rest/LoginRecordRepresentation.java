package org.b2code.admin.rest;

import org.b2code.geoip.CountryResolver;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;

public record LoginRecordRepresentation(
        Long id,
        String userId,
        long timestamp,
        String ipAddress,
        String countryCode,
        String country,
        String asn,
        String asDomain,
        String asName,
        String userAgent,
        String deviceOs,
        String deviceOsVersion,
        String deviceBrowser,
        String deviceType,
        Boolean deviceIsMobile,
        boolean emailSent
) {

    public static LoginRecordRepresentation fromEntity(LoginRecordEntity entity) {
        AsnEntity asnEntity = entity.getAsn();
        UserAgentEntity uaEntity = entity.getUserAgent();

        return new LoginRecordRepresentation(
                entity.getId(),
                entity.getUserId(),
                entity.getTime() != null ? entity.getTime().toEpochMilli() : 0L,
                entity.getIpAddress(),
                entity.getCountryCode(),
                CountryResolver.resolveName(entity.getCountryCode()),
                asnEntity != null ? AsnEntity.formatAsn(asnEntity.getAsn()) : null,
                asnEntity != null ? asnEntity.getAsDomain() : null,
                asnEntity != null ? asnEntity.getAsName() : null,
                uaEntity != null ? uaEntity.getUserAgent() : null,
                uaEntity != null ? uaEntity.getOs() : null,
                uaEntity != null ? uaEntity.getOsVersion() : null,
                uaEntity != null ? uaEntity.getBrowser() : null,
                uaEntity != null ? uaEntity.getDeviceType() : null,
                uaEntity != null ? uaEntity.getMobile() : null,
                entity.isEmailSent()
        );
    }
}
