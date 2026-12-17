package org.b2code.loginhistory;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.risk.ImpossibleTravelDetector;
import org.keycloak.events.Event;
import org.keycloak.provider.Provider;
import org.keycloak.representations.account.DeviceRepresentation;

import java.time.Instant;
import java.util.List;

public interface LoginHistoryProvider extends Provider {

    default void track(DeviceRepresentation device, String rawUserAgent, Event event, boolean emailSent) {
        track(device, rawUserAgent, event, emailSent, null, null, List.of());
    }

    default void track(
            DeviceRepresentation device,
            String rawUserAgent,
            Event event,
            boolean emailSent,
            byte[] incomingDeviceId,
            byte[] effectiveDeviceId
    ) {
        track(device, rawUserAgent, event, emailSent, incomingDeviceId, effectiveDeviceId, List.of());
    }

    void track(
            DeviceRepresentation device,
            String rawUserAgent,
            Event event,
            boolean emailSent,
            byte[] incomingDeviceId,
            byte[] effectiveDeviceId,
            List<PreMfaAttemptRecorder.Marker> preMfaMarkersToReplace
    );

    /**
     * Checks whether an alert email was already recorded for {@code userId} within the last
     * {@code cooldownMinutes} from the same IP address (or the same browser cookie in the same country).
     */
    default boolean hasRecentAlertEmail(
            String userId,
            String ipAddress,
            byte[] deviceId,
            String countryCode,
            int cooldownMinutes
    ) {
        return false;
    }

    /**
     * Persists a {@link org.b2code.risk.RiskFlags#PRE_MFA_ATTEMPT} record in an independent transaction
     * when primary authentication succeeded and the flow paused for MFA or failed downstream.
     * Returns the persisted record ID, or {@code null} if not stored.
     */
    default Long recordPreMfaAttempt(
            String userId,
            Instant timestamp,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            byte[] incomingDeviceId,
            boolean emailSent
    ) {
        return null;
    }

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

    /**
     * Evaluates physics- and context-based impossible travel for the current login attempt,
     * returning the full {@link ImpossibleTravelDetector.DetectionResult} (previous country,
     * distance, elapsed seconds, implied speed) for downstream actions/email templates.
     */
    default ImpossibleTravelDetector.DetectionResult evaluateImpossibleTravel(int windowMinutes) {
        return ImpossibleTravelDetector.DetectionResult.NONE;
    }

    GeoIpInfo getCurrentGeoIpInfo();
}
