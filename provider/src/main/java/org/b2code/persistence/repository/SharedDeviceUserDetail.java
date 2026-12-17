package org.b2code.persistence.repository;

import java.time.Instant;

/**
 * Aggregated per-account activity for a specific {@code GEOAWARE_DEVICE} browser within a realm.
 */
public record SharedDeviceUserDetail(
        String userId,
        String username,
        String federationId,
        String personId,
        boolean ignored,
        long loginCount,
        Instant firstSeen,
        Instant lastSeen,
        String lastIpAddress,
        String lastCountryCode,
        int riskFlags,
        long emailSentCount
) {
}
