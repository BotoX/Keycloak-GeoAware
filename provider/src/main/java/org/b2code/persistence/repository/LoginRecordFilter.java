package org.b2code.persistence.repository;

import lombok.Builder;

import java.time.Instant;

@Builder
public record LoginRecordFilter(
        String userId,
        String realmId,
        String ipAddress,
        String countryCode,
        Long asn,
        Instant dateFrom,
        Instant dateTo,
        String search,
        Boolean emailSent
) {
}
