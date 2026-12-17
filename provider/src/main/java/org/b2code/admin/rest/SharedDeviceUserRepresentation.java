package org.b2code.admin.rest;

import org.b2code.geoip.CountryResolver;
import org.b2code.persistence.repository.SharedDeviceUserDetail;
import org.b2code.risk.RiskFlags;

import java.util.List;

public record SharedDeviceUserRepresentation(
        String userId,
        String username,
        String federationId,
        String federationName,
        String personId,
        boolean ignored,
        long loginCount,
        long firstSeen,
        long lastSeen,
        String lastIpAddress,
        String lastCountryCode,
        String lastCountry,
        int riskFlags,
        List<String> riskFlagNames,
        long emailSentCount
) {

    public static SharedDeviceUserRepresentation from(
            SharedDeviceUserDetail detail,
            String federationId,
            String federationName
    ) {
        // Strip SHARED_DEVICE bit from per-user alert summary inside the shared-device detail table
        // so only actual security risk flags (IMPOSSIBLE_TRAVEL, VPN, HOSTING, RELAY) stand out.
        int securityFlags = detail.riskFlags() & RiskFlags.ANY_RISK_MASK;
        return new SharedDeviceUserRepresentation(
                detail.userId(),
                detail.username(),
                federationId,
                federationName,
                detail.personId(),
                detail.ignored(),
                detail.loginCount(),
                detail.firstSeen() != null ? detail.firstSeen().toEpochMilli() : 0L,
                detail.lastSeen() != null ? detail.lastSeen().toEpochMilli() : 0L,
                detail.lastIpAddress(),
                detail.lastCountryCode(),
                CountryResolver.resolveName(detail.lastCountryCode()),
                securityFlags,
                RiskFlags.toNames(securityFlags),
                detail.emailSentCount()
        );
    }
}
