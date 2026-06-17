package org.b2code.geoip.provider.ipinfo;

import com.maxmind.db.MaxMindDbConstructor;
import com.maxmind.db.MaxMindDbParameter;

public class IpInfoLiteResult {
    public final String asn;
    public final String as_domain;
    public final String as_name;
    public final String continent;
    public final String continent_code;
    public final String country;
    public final String country_code;

    @MaxMindDbConstructor
    public IpInfoLiteResult(
        @MaxMindDbParameter(name = "asn") String asn,
        @MaxMindDbParameter(name = "as_domain") String as_domain,
        @MaxMindDbParameter(name = "as_name") String as_name,
        @MaxMindDbParameter(name = "continent") String continent,
        @MaxMindDbParameter(name = "continent_code") String continent_code,
        @MaxMindDbParameter(name = "country") String country,
        @MaxMindDbParameter(name = "country_code") String country_code
    ){
        this.asn = asn;
        this.as_domain = as_domain;
        this.as_name = as_name;
        this.continent = continent;
        this.continent_code = continent_code;
        this.country = country;
        this.country_code = country_code;
    }
}