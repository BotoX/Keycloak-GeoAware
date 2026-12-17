package org.b2code.loginhistory;

import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.keycloak.common.util.Time;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Coordinates deferred recording of {@link org.b2code.risk.RiskFlags#PRE_MFA_ATTEMPT} rows
 * across an authentication request.
 *
 * <p>When primary authentication succeeds (username+password) and an authenticator registers a
 * pre-MFA attempt, the database insert is deferred until the end of the current HTTP request:
 * <ul>
 *   <li>If {@code EventType.LOGIN} fires during the same request (e.g. Passkey, Trusted Device,
 *       or no MFA required), the pending pre-MFA stub write is skipped completely — zero extra
 *       database writes or deletes.</li>
 *   <li>If the request pauses for an MFA challenge (or fails/denies downstream without completing
 *       login), a single {@code PRE_MFA_ATTEMPT} row is persisted in an independent transaction
 *       with a whole-second timestamp matching MariaDB {@code DATETIME} precision.</li>
 *   <li>When a subsequent request in the same {@link AuthenticationSessionModel} completes login,
 *       {@link #consumeMarkersToReplace(KeycloakSession, AuthenticationSessionModel)} returns the
 *       persisted marker(s) so {@link LoginHistoryProvider#track} atomically replaces the stub
 *       row with the final completed login record.</li>
 * </ul>
 */
@JBossLog
public final class PreMfaAttemptRecorder {

    public static final String PENDING_ATTEMPT_SESSION_ATTR = "geoaware.pending_pre_mfa_attempt";
    public static final String LOGIN_COMPLETED_SESSION_ATTR = "geoaware.login_completed";
    public static final String PRE_MFA_MARKERS_AUTH_NOTE = "geoaware.pre_mfa_attempts";

    private PreMfaAttemptRecorder() {
    }

    /**
     * Identifies a persisted {@code PRE_MFA_ATTEMPT} row for atomic replacement when login completes.
     * Uses whole-second precision so {@code Instant} equality matches MariaDB {@code DATETIME} columns.
     */
    public record Marker(long epochSecond, String ipAddress) {

        public Instant timestamp() {
            return Instant.ofEpochSecond(epochSecond);
        }

        public String encode() {
            return ipAddress == null || ipAddress.isBlank()
                    ? String.valueOf(epochSecond)
                    : epochSecond + "|" + ipAddress.trim();
        }

        public static Marker decode(String raw) {
            if (raw == null || raw.isBlank()) {
                return null;
            }
            String trimmed = raw.trim();
            int sep = trimmed.indexOf('|');
            String tsPart = sep >= 0 ? trimmed.substring(0, sep).trim() : trimmed;
            String ipPart = sep >= 0 ? trimmed.substring(sep + 1).trim() : null;
            if (ipPart != null && ipPart.isEmpty()) {
                ipPart = null;
            }
            try {
                long sec = Long.parseLong(tsPart);
                return new Marker(sec, ipPart);
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    private static final class PendingAttempt {
        final String userId;
        final Marker marker;
        final GeoIpInfo geoIpInfo;
        final DeviceRepresentation device;
        final String rawUserAgent;
        final byte[] incomingDeviceId;
        final LoginHistoryProvider loginHistory;
        boolean emailSent;
        boolean persisted;

        PendingAttempt(
                String userId,
                Marker marker,
                GeoIpInfo geoIpInfo,
                DeviceRepresentation device,
                String rawUserAgent,
                byte[] incomingDeviceId,
                LoginHistoryProvider loginHistory,
                boolean emailSent
        ) {
            this.userId = userId;
            this.marker = marker;
            this.geoIpInfo = geoIpInfo;
            this.device = device;
            this.rawUserAgent = rawUserAgent;
            this.incomingDeviceId = incomingDeviceId;
            this.loginHistory = loginHistory;
            this.emailSent = emailSent;
        }
    }

    public static Marker recordDeferred(
            KeycloakSession session,
            UserModel user,
            AuthenticationSessionModel authSession,
            String remoteAddr,
            boolean emailSent
    ) {
        GeoIpInfo geoIp = resolveGeoIp(session, remoteAddr);
        return recordDeferred(session, user, authSession, geoIp, null, null, null, emailSent);
    }

    public static Marker recordDeferred(
            KeycloakSession session,
            UserModel user,
            AuthenticationSessionModel authSession,
            boolean emailSent
    ) {
        return recordDeferred(session, user, authSession, null, null, null, null, emailSent);
    }

    public static Marker recordDeferred(
            KeycloakSession session,
            UserModel user,
            AuthenticationSessionModel authSession,
            GeoIpInfo preResolvedGeoIp,
            DeviceRepresentation preResolvedDevice,
            String preResolvedUserAgent,
            byte[] preResolvedDeviceId,
            boolean emailSent
    ) {
        if (session == null || user == null || user.getId() == null || user.getId().isBlank()) {
            return null;
        }

        PendingAttempt existing = getPendingAttempt(session);
        if (existing != null && existing.userId.equals(user.getId())) {
            existing.emailSent |= emailSent;
            return existing.marker;
        }

        LoginHistoryProvider loginHistory = session.getProvider(LoginHistoryProvider.class);
        if (loginHistory == null) {
            return null;
        }

        GeoIpInfo geoIpInfo = preResolvedGeoIp != null ? preResolvedGeoIp : resolveGeoIp(session);
        if (geoIpInfo == null || geoIpInfo.ip() == null || geoIpInfo.ip().isBlank()) {
            return null;
        }

        DeviceRepresentation device = preResolvedDevice != null ? preResolvedDevice : resolveDevice(session);
        String rawUserAgent = preResolvedUserAgent != null ? preResolvedUserAgent : RequestUserAgentHelper.extract(session);
        byte[] incomingDeviceId = preResolvedDeviceId != null ? preResolvedDeviceId : DeviceCookieHelper.readDeviceId(session);

        long epochSecond = Time.currentTimeMillis() / 1000L;
        Marker marker = new Marker(epochSecond, geoIpInfo.ip());
        PendingAttempt pending = new PendingAttempt(
                user.getId(),
                marker,
                geoIpInfo,
                device,
                rawUserAgent,
                incomingDeviceId,
                loginHistory,
                emailSent);

        session.setAttribute(PENDING_ATTEMPT_SESSION_ATTR, pending);
        if (authSession != null) {
            appendMarker(authSession, marker);
        }

        KeycloakTransactionManager txManager = session.getTransactionManager();
        if (txManager != null && txManager.isActive()) {
            txManager.enlistAfterCompletion(new AbstractKeycloakTransaction() {
                @Override
                protected void commitImpl() {
                    persistIfNotCompleted(session, pending);
                }

                @Override
                protected void rollbackImpl() {
                    persistIfNotCompleted(session, pending);
                }
            });
        } else {
            persistIfNotCompleted(session, pending);
        }

        return marker;
    }

    /**
     * Marks an already-scheduled pending pre-MFA attempt in the current request as having sent an
     * alert email, without creating a new pending attempt if none was scheduled.
     */
    public static void markEmailSentIfPending(KeycloakSession session) {
        PendingAttempt pending = getPendingAttempt(session);
        if (pending != null) {
            pending.emailSent = true;
        }
    }

    public static boolean isEmailSentInCurrentRequest(KeycloakSession session) {
        PendingAttempt pending = getPendingAttempt(session);
        return pending != null && pending.emailSent;
    }

    /**
     * Marks that {@code EventType.LOGIN} completed in the current HTTP request so any deferred
     * pre-MFA stub write for this request is skipped.
     */
    public static void markLoginCompleted(KeycloakSession session) {
        if (session != null) {
            session.setAttribute(LOGIN_COMPLETED_SESSION_ATTR, Boolean.TRUE);
        }
    }

    public static boolean isLoginCompleted(KeycloakSession session) {
        if (session == null) {
            return false;
        }
        return Boolean.TRUE.equals(session.getAttribute(LOGIN_COMPLETED_SESSION_ATTR));
    }

    /**
     * Consumes persisted pre-MFA markers from {@code authSession} to delete when the completed login
     * is written. Any unpersisted marker belonging to the current HTTP request (which will be skipped
     * because login completed in the same request) is automatically excluded.
     */
    public static List<Marker> consumeMarkersToReplace(
            KeycloakSession session,
            AuthenticationSessionModel authSession
    ) {
        if (authSession == null) {
            return List.of();
        }
        String raw = authSession.getAuthNote(PRE_MFA_MARKERS_AUTH_NOTE);
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        authSession.removeAuthNote(PRE_MFA_MARKERS_AUTH_NOTE);

        List<Marker> markers = parseMarkers(raw);
        PendingAttempt current = getPendingAttempt(session);
        if (current != null && !current.persisted && current.marker != null) {
            markers = markers.stream()
                    .filter(m -> !Objects.equals(m, current.marker))
                    .toList();
        }
        return markers;
    }

    static void appendMarker(AuthenticationSessionModel authSession, Marker marker) {
        if (authSession == null || marker == null) {
            return;
        }
        String encoded = marker.encode();
        String existing = authSession.getAuthNote(PRE_MFA_MARKERS_AUTH_NOTE);
        String next = (existing == null || existing.isBlank())
                ? encoded
                : existing + "," + encoded;
        authSession.setAuthNote(PRE_MFA_MARKERS_AUTH_NOTE, next);
    }

    public static List<Marker> parseMarkers(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        String[] parts = raw.split(",");
        List<Marker> markers = new ArrayList<>(parts.length);
        for (String part : parts) {
            Marker decoded = Marker.decode(part);
            if (decoded != null) {
                markers.add(decoded);
            }
        }
        return markers;
    }

    private static PendingAttempt getPendingAttempt(KeycloakSession session) {
        if (session == null) {
            return null;
        }
        Object attr = session.getAttribute(PENDING_ATTEMPT_SESSION_ATTR);
        return attr instanceof PendingAttempt pending ? pending : null;
    }

    private static void persistIfNotCompleted(KeycloakSession session, PendingAttempt pending) {
        if (pending.persisted || isLoginCompleted(session)) {
            return;
        }
        pending.persisted = true;
        try {
            pending.loginHistory.recordPreMfaAttempt(
                    pending.userId,
                    pending.marker.timestamp(),
                    pending.geoIpInfo,
                    pending.device,
                    pending.rawUserAgent,
                    pending.incomingDeviceId,
                    pending.emailSent);
        } catch (Exception e) {
            log.warnf(e, "Failed to record pre-MFA GeoAware attempt for user %s", pending.userId);
        }
    }

    private static GeoIpInfo resolveGeoIp(KeycloakSession session) {
        return resolveGeoIp(session, null);
    }

    private static GeoIpInfo resolveGeoIp(KeycloakSession session, String fallbackRemoteAddr) {
        String ip = fallbackRemoteAddr;
        if (ip == null || ip.isBlank()) {
            KeycloakContext context = session.getContext();
            if (context != null && context.getConnection() != null) {
                ip = context.getConnection().getRemoteAddr();
            }
        }
        if (ip == null || ip.isBlank()) {
            return null;
        }
        GeoIpProvider geoIpProvider = session.getProvider(GeoIpProvider.class);
        return geoIpProvider != null ? geoIpProvider.getIpInfo(ip) : null;
    }

    private static DeviceRepresentation resolveDevice(KeycloakSession session) {
        DeviceRepresentationProvider deviceProvider = session.getProvider(DeviceRepresentationProvider.class);
        return deviceProvider != null ? deviceProvider.deviceRepresentation() : null;
    }
}
