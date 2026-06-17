package org.b2code.geoip.provider.ipinfo;

import lombok.experimental.UtilityClass;
import org.b2code.geoip.persistence.entity.GeoIpInfo;

@UtilityClass
public class IpInfoHelper {

    GeoIpInfo map(IpInfoLiteResult ipInfoResponse, String ipAddress) {
        return GeoIpInfo.builder()
                .ip(ipAddress)
                .countryCode(ipInfoResponse.country_code)
                .country(ipInfoResponse.country)
                .asn(ipInfoResponse.asn)
                .as_domain(ipInfoResponse.as_domain)
                .as_name(ipInfoResponse.as_name)
                .build();
    }
}
