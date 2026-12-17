package org.b2code.authentication;

import org.b2code.loginhistory.LoginHistoryProvider;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Map;

public class UnknownLocationConditionalAuthenticator implements ConditionalAuthenticator {

    public static final String LOOKBACK_DAYS_CONFIG_KEY = "lookbackDays";
    public static final String NEGATE_CONFIG_KEY = "negate";

    /**
     * Auth session note recording the effective lookback window (in days) that triggered an
     * unknown-location match, so downstream GeoAware notification emails can expose {@code lookback_days}.
     */
    public static final String LOOKBACK_DAYS_AUTH_NOTE = "geoaware.lookback_days";

    public static final int DEFAULT_LOOKBACK_DAYS = 0;

    public static final UnknownLocationConditionalAuthenticator SINGLETON = new UnknownLocationConditionalAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        Map<String, String> cfg = config != null && config.getConfig() != null
                ? config.getConfig()
                : Map.of();

        int lookbackDays = parseLookbackDays(cfg.get(LOOKBACK_DAYS_CONFIG_KEY));
        boolean negate = Boolean.parseBoolean(cfg.get(NEGATE_CONFIG_KEY));

        LoginHistoryProvider loginHistory = context.getSession().getProvider(LoginHistoryProvider.class);
        boolean result = loginHistory != null && loginHistory.isUnknownLocation(lookbackDays);
        boolean matched = negate != result;

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if (authSession != null && matched && !negate) {
            int effectiveDays = lookbackDays > 0
                    ? lookbackDays
                    : (loginHistory != null ? loginHistory.getRetentionDays() : 0);
            if (effectiveDays > 0) {
                authSession.setAuthNote(LOOKBACK_DAYS_AUTH_NOTE, String.valueOf(effectiveDays));
            }
        }
        return matched;
    }

    static int parseLookbackDays(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_LOOKBACK_DAYS;
        }
        try {
            return Math.max(0, Integer.parseInt(raw.trim()));
        } catch (NumberFormatException e) {
            return DEFAULT_LOOKBACK_DAYS;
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
