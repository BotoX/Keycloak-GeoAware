package org.b2code.geoip.persistence.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@NoArgsConstructor
@AllArgsConstructor
@Builder
@Data
@Embeddable
public class GeoIpInfo {

    @Column(name = "IP_ADDRESS", length = 45, nullable = false)
    private String ip;

    @Column(name = "COUNTRY_CODE", length = 2)
    private String countryCode;

    @Column(name = "COUNTRY", length = 100)
    private String country;

    @Column(name = "ASN", length = 8)
    private String asn;

    @Column(name = "AS_DOMAIN", length = 100)
    private String as_domain;

    @Column(name = "AS_NAME", length = 100)
    private String as_name;

}
