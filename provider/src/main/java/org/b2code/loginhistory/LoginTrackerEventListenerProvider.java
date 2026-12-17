package org.b2code.loginhistory;

import lombok.extern.jbosslog.JBossLog;
import org.b2code.authentication.IpAuthenticator;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.ArrayList;
import java.util.List;

@JBossLog
public class LoginTrackerEventListenerProvider implements EventListenerProvider {

    private record PendingLogin(
            Event event,
            DeviceRepresentation device,
            String userAgent,
            boolean emailSent,
            byte[] incomingDeviceId,
            byte[] effectiveDeviceId,
            List<PreMfaAttemptRecorder.Marker> preMfaMarkersToReplace
    ) {
    }

    private final KeycloakSession session;
    private final List<PendingLogin> pendingLogins = new ArrayList<>();

    public LoginTrackerEventListenerProvider(KeycloakSession session) {
        this.session = session;
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override
            protected void commitImpl() {
                for (PendingLogin pending : pendingLogins) {
                    trackLogin(pending);
                }
                pendingLogins.clear();
            }

            @Override
            protected void rollbackImpl() {
                pendingLogins.clear();
            }
        });
    }

    @Override
    public void onEvent(Event event) {
        if (EventType.LOGIN == event.getType()) {
            PreMfaAttemptRecorder.markLoginCompleted(session);
            DeviceRepresentationProvider deviceProvider = session.getProvider(DeviceRepresentationProvider.class);
            DeviceRepresentation device = deviceProvider != null ? deviceProvider.deviceRepresentation() : null;
            String userAgent = RequestUserAgentHelper.extract(session);
            boolean emailSent = consumeEmailSentFlag(event);
            List<PreMfaAttemptRecorder.Marker> preMfaMarkers = consumePreMfaMarkers();
            LoginHistoryProvider history = session.getProvider(LoginHistoryProvider.class);
            DeviceCookieHelper.CookieState cookieState = history != null
                    ? history.resolveOrIssueDeviceCookie(event)
                    : DeviceCookieHelper.CookieState.NONE;
            pendingLogins.add(new PendingLogin(
                    event.clone(),
                    device,
                    userAgent,
                    emailSent,
                    cookieState.incomingDeviceId(),
                    cookieState.effectiveDeviceId(),
                    preMfaMarkers));
        }
    }

    private boolean consumeEmailSentFlag(Event event) {
        boolean fromNote = false;
        KeycloakContext context = session.getContext();
        AuthenticationSessionModel authSession = context != null ? context.getAuthenticationSession() : null;
        if (authSession != null && "true".equals(authSession.getAuthNote(IpAuthenticator.EMAIL_SENT_AUTH_NOTE))) {
            authSession.removeAuthNote(IpAuthenticator.EMAIL_SENT_AUTH_NOTE);
            fromNote = true;
        }
        boolean fromEventDetail = event.getDetails() != null
                && "true".equals(event.getDetails().get(IpAuthenticator.EVENT_DETAIL_EMAIL_SENT));
        return fromNote || fromEventDetail;
    }

    private List<PreMfaAttemptRecorder.Marker> consumePreMfaMarkers() {
        KeycloakContext context = session.getContext();
        AuthenticationSessionModel authSession = context != null ? context.getAuthenticationSession() : null;
        return PreMfaAttemptRecorder.consumeMarkersToReplace(session, authSession);
    }

    private void trackLogin(PendingLogin pending) {
        try {
            session.getProvider(LoginHistoryProvider.class)
                    .track(
                            pending.device(),
                            pending.userAgent(),
                            pending.event(),
                            pending.emailSent(),
                            pending.incomingDeviceId(),
                            pending.effectiveDeviceId(),
                            pending.preMfaMarkersToReplace());
        } catch (Exception e) {
            log.error("Failed to track login event", e);
        }
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        // NOOP
    }

    @Override
    public void close() {
        // NOOP
    }
}
