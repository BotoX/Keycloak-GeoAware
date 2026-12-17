package org.b2code.persistence.repository;

import java.time.Instant;
import java.util.List;

/**
 * Aggregated summary of a {@code GEOAWARE_DEVICE} browser ID used by multiple distinct people in a realm.
 */
public record SharedDeviceSummary(
        byte[] deviceId,
        long distinctUserCount,
        long distinctAccountCount,
        long loginCount,
        Instant lastSeen,
        String lastIpAddress,
        String lastCountryCode,
        Long lastAsn,
        String lastAsName,
        String lastDeviceBrowser,
        String lastDeviceOs,
        boolean onCampus,
        boolean trustedVpn,
        List<SharedDevicePreviewUser> previewUsers
) {
    public SharedDeviceSummary(
            byte[] deviceId,
            long distinctUserCount,
            long loginCount,
            Instant lastSeen,
            String lastIpAddress,
            String lastCountryCode,
            Long lastAsn,
            String lastAsName,
            String lastDeviceBrowser,
            String lastDeviceOs
    ) {
        this(
                deviceId,
                distinctUserCount,
                distinctUserCount,
                loginCount,
                lastSeen,
                lastIpAddress,
                lastCountryCode,
                lastAsn,
                lastAsName,
                lastDeviceBrowser,
                lastDeviceOs,
                false,
                false,
                List.of()
        );
    }
}
