package org.b2code.authentication;

import org.b2code.loginhistory.LoginHistoryProvider;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.Map;

/**
 * Conditional authenticator that matches when the browser does not present a recognized,
 * non-shared {@code GEOAWARE_DEVICE} cookie with prior clean login history for the user.
 */
public class UnknownDeviceConditionalAuthenticator implements ConditionalAuthenticator {

    public static final String MIN_AGE_HOURS_CONFIG_KEY = "minAgeHours";
    public static final String NEGATE_CONFIG_KEY = "negate";

    public static final int DEFAULT_MIN_AGE_HOURS = 0;

    public static final UnknownDeviceConditionalAuthenticator SINGLETON = new UnknownDeviceConditionalAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticatorConfigModel configModel = context.getAuthenticatorConfig();
        Map<String, String> cfg = configModel != null && configModel.getConfig() != null
                ? configModel.getConfig()
                : Map.of();

        int minAgeHours = parseMinAgeHours(cfg.get(MIN_AGE_HOURS_CONFIG_KEY));
        boolean negate = Boolean.parseBoolean(cfg.get(NEGATE_CONFIG_KEY));

        LoginHistoryProvider loginHistory = context.getSession().getProvider(LoginHistoryProvider.class);
        boolean matched = loginHistory != null && loginHistory.isUnknownDevice(minAgeHours);
        return negate != matched;
    }

    private static int parseMinAgeHours(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_MIN_AGE_HOURS;
        }
        try {
            int parsed = Integer.parseInt(raw.trim());
            return Math.max(0, parsed);
        } catch (NumberFormatException e) {
            return DEFAULT_MIN_AGE_HOURS;
        }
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
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // NOOP
    }

    @Override
    public void close() {
        // NOOP
    }
}
