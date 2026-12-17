package org.b2code.admin.rest;

import org.b2code.geoip.CountryResolver;
import org.b2code.loginhistory.DeviceCookieHelper;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.repository.SharedDevicePreviewUser;
import org.b2code.persistence.repository.SharedDeviceSummary;

import java.util.List;

public record SharedDeviceRepresentation(
        String deviceId,
        long distinctUserCount,
        long distinctAccountCount,
        long loginCount,
        long lastSeen,
        String lastIpAddress,
        String lastCountryCode,
        String lastCountry,
        String lastAsn,
        String lastAsName,
        String lastDeviceBrowser,
        String lastDeviceOs,
        boolean onCampus,
        boolean trustedVpn,
        List<SharedDevicePreviewUser> previewUsers
) {

    public static SharedDeviceRepresentation from(SharedDeviceSummary summary) {
        return new SharedDeviceRepresentation(
                DeviceCookieHelper.formatHex(summary.deviceId()),
                summary.distinctUserCount(),
                summary.distinctAccountCount(),
                summary.loginCount(),
                summary.lastSeen() != null ? summary.lastSeen().toEpochMilli() : 0L,
                summary.lastIpAddress(),
                summary.lastCountryCode(),
                CountryResolver.resolveName(summary.lastCountryCode()),
                summary.lastAsn() != null ? AsnEntity.formatAsn(summary.lastAsn()) : null,
                summary.lastAsName(),
                summary.lastDeviceBrowser(),
                summary.lastDeviceOs(),
                summary.onCampus(),
                summary.trustedVpn(),
                summary.previewUsers() != null ? summary.previewUsers() : List.of()
        );
    }
}
