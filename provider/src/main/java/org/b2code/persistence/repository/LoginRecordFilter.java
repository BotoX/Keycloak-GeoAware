package org.b2code.persistence.repository;

import lombok.Builder;

import java.time.Instant;

@Builder
public record LoginRecordFilter(
        String userId,
        String realmId,
        String federationId,
        String ipAddress,
        String countryCode,
        String excludeCountryCode,
        Long asn,
        Instant dateFrom,
        Instant dateTo,
        String search,
        Boolean emailSent,
        Integer riskFlagMask,
        byte[] deviceId
) {
    /** Sentinel value for {@link #federationId()} matching local (non-federated) users. */
    public static final String LOCAL_FEDERATION = "__LOCAL__";
}
