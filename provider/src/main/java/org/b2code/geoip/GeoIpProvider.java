package org.b2code.geoip;

import org.keycloak.provider.Provider;

public interface GeoIpProvider extends Provider {

    GeoIpInfo getIpInfo(String ipAddress);
}
