package org.b2code.admin.rest;

import org.b2code.geoip.CountryResolver;
import org.b2code.loginhistory.DeviceCookieHelper;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.b2code.risk.RiskFlags;

import java.util.List;

public record LoginRecordRepresentation(
        Long id,
        String userId,
        String username,
        String federationId,
        String federationName,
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
        boolean emailSent,
        int riskFlags,
        List<String> riskFlagNames,
        String deviceId,
        Long deviceUserCount,
        boolean sharedDevice
) {

    public static LoginRecordRepresentation fromEntity(LoginRecordEntity entity) {
        return fromEntity(entity, null, null, null, null, false);
    }

    public static LoginRecordRepresentation fromEntity(
            LoginRecordEntity entity,
            String username,
            String federationId,
            String federationName
    ) {
        return fromEntity(entity, username, federationId, federationName, null, false);
    }

    public static LoginRecordRepresentation fromEntity(
            LoginRecordEntity entity,
            String username,
            String federationId,
            String federationName,
            Long deviceUserCount,
            boolean sharedDevice
    ) {
        AsnEntity asnEntity = entity.getAsn();
        UserAgentEntity uaEntity = entity.getUserAgent();
        int flags = entity.getRiskFlags();

        return new LoginRecordRepresentation(
                entity.getId(),
                entity.getUserId(),
                username,
                federationId,
                federationName,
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
                entity.isEmailSent(),
                flags,
                RiskFlags.toNames(flags),
                DeviceCookieHelper.formatHex(entity.getDeviceId()),
                deviceUserCount,
                sharedDevice
        );
    }
}
