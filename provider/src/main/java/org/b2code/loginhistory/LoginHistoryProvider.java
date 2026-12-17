package org.b2code.loginhistory;

import org.b2code.geoip.GeoIpInfo;
import org.keycloak.events.Event;
import org.keycloak.provider.Provider;
import org.keycloak.representations.account.DeviceRepresentation;

public interface LoginHistoryProvider extends Provider {

    void track(DeviceRepresentation device, String rawUserAgent, Event event, boolean emailSent);

    boolean isUnknownLocation();

    boolean isImpossibleTravel(int windowMinutes, boolean triggerOnVpn, boolean triggerOnHosting);

    GeoIpInfo getCurrentGeoIpInfo();
}
