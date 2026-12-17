package org.b2code.loginhistory;

import org.b2code.geoip.GeoIpInfo;
import org.keycloak.events.Event;
import org.keycloak.provider.Provider;
import org.keycloak.representations.account.DeviceRepresentation;

public interface LoginHistoryProvider extends Provider {

    default void track(DeviceRepresentation device, String rawUserAgent, Event event, boolean emailSent) {
        track(device, rawUserAgent, event, emailSent, null, null);
    }

    void track(
            DeviceRepresentation device,
            String rawUserAgent,
            Event event,
            boolean emailSent,
            byte[] incomingDeviceId,
            byte[] effectiveDeviceId
    );

    default DeviceCookieHelper.CookieState resolveOrIssueDeviceCookie(Event event) {
        return DeviceCookieHelper.CookieState.NONE;
    }

    boolean isUnknownLocation();

    default boolean isUnknownDevice(int minAgeHours) {
        return false;
    }

    default int getSharedDeviceUserThreshold() {
        return getSharedDevicePolicy().userThreshold();
    }

    default SharedDevicePolicy getSharedDevicePolicy() {
        return SharedDevicePolicy.DEFAULT;
    }

    default boolean isImpossibleTravel(int windowMinutes, boolean triggerOnVpn, boolean triggerOnHosting) {
        return isImpossibleTravel(windowMinutes, triggerOnVpn, triggerOnHosting, false);
    }

    boolean isImpossibleTravel(int windowMinutes, boolean triggerOnVpn, boolean triggerOnHosting, boolean triggerOnRelay);

    GeoIpInfo getCurrentGeoIpInfo();
}
