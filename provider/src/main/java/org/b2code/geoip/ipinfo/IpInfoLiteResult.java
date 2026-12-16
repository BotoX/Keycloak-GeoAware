package org.b2code.geoip.ipinfo;

import com.maxmind.db.MaxMindDbConstructor;
import com.maxmind.db.MaxMindDbParameter;

public record IpInfoLiteResult(
        String asn,
        String asDomain,
        String asName,
        String continent,
        String continentCode,
        String country,
        String countryCode
) {

    @MaxMindDbConstructor
    public IpInfoLiteResult(
            @MaxMindDbParameter(name = "asn") String asn,
            @MaxMindDbParameter(name = "as_domain") String asDomain,
            @MaxMindDbParameter(name = "as_name") String asName,
            @MaxMindDbParameter(name = "continent") String continent,
            @MaxMindDbParameter(name = "continent_code") String continentCode,
            @MaxMindDbParameter(name = "country") String country,
            @MaxMindDbParameter(name = "country_code") String countryCode
    ) {
        this.asn = asn;
        this.asDomain = asDomain;
        this.asName = asName;
        this.continent = continent;
        this.continentCode = continentCode;
        this.country = country;
        this.countryCode = countryCode;
    }
}
