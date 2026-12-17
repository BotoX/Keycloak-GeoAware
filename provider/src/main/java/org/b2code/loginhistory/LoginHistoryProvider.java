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

    default boolean isUnknownLocation() {
        return isUnknownLocation(0);
    }

    /**
     * Returns true when the current login's country has not been used by the authenticated user
     * within the last {@code lookbackDays} days (or across the full retained history when {@code <= 0}).
     */
    boolean isUnknownLocation(int lookbackDays);

    /**
     * Configured login-history retention window in hours ({@code <= 0} means cleanup disabled).
     */
    default int getRetentionHours() {
        return 24 * 30;
    }

    /**
     * Configured login-history retention window rounded to whole days ({@code 0} when cleanup disabled).
     */
    default int getRetentionDays() {
        int hours = getRetentionHours();
        return hours > 0 ? Math.max(1, Math.round(hours / 24.0f)) : 0;
    }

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
