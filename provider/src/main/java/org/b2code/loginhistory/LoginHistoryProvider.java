package org.b2code.loginhistory;

import org.b2code.geoip.GeoIpInfo;
import org.keycloak.events.Event;
import org.keycloak.provider.Provider;
import org.keycloak.representations.account.DeviceRepresentation;

public interface LoginHistoryProvider extends Provider {

    void track(DeviceRepresentation device, String rawUserAgent, Event event, boolean emailSent);

    boolean isUnknownLocation();

    default boolean isImpossibleTravel(int windowMinutes, boolean triggerOnVpn, boolean triggerOnHosting) {
        return isImpossibleTravel(windowMinutes, triggerOnVpn, triggerOnHosting, false);
    }

    boolean isImpossibleTravel(int windowMinutes, boolean triggerOnVpn, boolean triggerOnHosting, boolean triggerOnRelay);

    GeoIpInfo getCurrentGeoIpInfo();
}
