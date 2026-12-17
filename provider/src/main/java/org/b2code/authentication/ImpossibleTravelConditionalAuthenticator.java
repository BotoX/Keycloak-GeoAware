package org.b2code.authentication;

import org.b2code.loginhistory.LoginHistoryProvider;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.Map;

public class ImpossibleTravelConditionalAuthenticator implements ConditionalAuthenticator {

    public static final String WINDOW_MINUTES_CONFIG_KEY = "windowMinutes";
    public static final String TRIGGER_ON_VPN_CONFIG_KEY = "triggerOnVpn";
    public static final String TRIGGER_ON_HOSTING_CONFIG_KEY = "triggerOnHosting";
    public static final String TRIGGER_ON_RELAY_CONFIG_KEY = "triggerOnRelay";
    public static final String NEGATE_CONFIG_KEY = "negate";

    public static final int DEFAULT_WINDOW_MINUTES = 0; // 0 = use provider default (24h physics-based lookback)

    public static final ImpossibleTravelConditionalAuthenticator SINGLETON = new ImpossibleTravelConditionalAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticatorConfigModel configModel = context.getAuthenticatorConfig();
        Map<String, String> cfg = configModel != null && configModel.getConfig() != null
                ? configModel.getConfig()
                : Map.of();

        int windowMinutes = parseWindowMinutes(cfg.get(WINDOW_MINUTES_CONFIG_KEY));
        boolean triggerOnVpn = Boolean.parseBoolean(cfg.get(TRIGGER_ON_VPN_CONFIG_KEY));
        boolean triggerOnHosting = Boolean.parseBoolean(cfg.get(TRIGGER_ON_HOSTING_CONFIG_KEY));
        boolean triggerOnRelay = Boolean.parseBoolean(cfg.get(TRIGGER_ON_RELAY_CONFIG_KEY));
        boolean negate = Boolean.parseBoolean(cfg.get(NEGATE_CONFIG_KEY));

        LoginHistoryProvider loginHistory = context.getSession().getProvider(LoginHistoryProvider.class);
        boolean matched = loginHistory != null
                && loginHistory.isImpossibleTravel(windowMinutes, triggerOnVpn, triggerOnHosting, triggerOnRelay);
        return negate != matched;
    }

    private static int parseWindowMinutes(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_WINDOW_MINUTES;
        }
        try {
            int parsed = Integer.parseInt(raw.trim());
            return parsed > 0 ? parsed : DEFAULT_WINDOW_MINUTES;
        } catch (NumberFormatException e) {
            return DEFAULT_WINDOW_MINUTES;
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
