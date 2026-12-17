package org.b2code.authentication;

import lombok.RequiredArgsConstructor;
import org.b2code.loginhistory.PreMfaAttemptRecorder;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * Unconditional pre-MFA checkpoint authenticator.
 *
 * <p>Place this execution as {@code REQUIRED} immediately after primary authentication
 * (e.g. username/password) and before your MFA subflow. Whenever a user passes primary
 * authentication and the flow pauses for MFA (or fails/is denied downstream), a
 * {@link org.b2code.risk.RiskFlags#PRE_MFA_ATTEMPT} row is recorded in GeoAware even if no
 * alert email was sent or risk flag triggered.
 *
 * <p>If login completes in the same request (Passkey, Trusted Device, no MFA), no stub row is
 * written. If MFA succeeds in a subsequent request, the stub row is atomically replaced by the
 * final completed login row (zero duplicates).
 */
@RequiredArgsConstructor
public class PreMfaAttemptAuthenticator implements Authenticator {

    private final KeycloakSession session;

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        String remoteAddr = context.getConnection() != null ? context.getConnection().getRemoteAddr() : null;
        PreMfaAttemptRecorder.recordDeferred(
                session,
                context.getUser(),
                context.getAuthenticationSession(),
                remoteAddr,
                false);
        context.success();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // NOOP
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // NOOP
    }

    @Override
    public void close() {
        // NOOP
    }
}
