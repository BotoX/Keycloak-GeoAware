package org.b2code.geoip;

import org.b2code.persistence.entity.AsnEntity;

public record GeoIpInfo(
        String ip,
        String countryCode,
        String country,
        Long asn,
        String asDomain,
        String asName
) {

    public static GeoIpInfo empty(String ip) {
        return new GeoIpInfo(ip, null, null, null, null, null);
    }

    public String formattedAsn() {
        return AsnEntity.formatAsn(asn);
    }
}
