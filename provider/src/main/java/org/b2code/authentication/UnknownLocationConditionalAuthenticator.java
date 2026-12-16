package org.b2code.authentication;

import org.b2code.loginhistory.LoginHistoryProvider;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class UnknownLocationConditionalAuthenticator implements ConditionalAuthenticator {

    public static final String NEGATE_CONFIG_KEY = "negate";

    public static final UnknownLocationConditionalAuthenticator SINGLETON = new UnknownLocationConditionalAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        boolean result = context.getSession().getProvider(LoginHistoryProvider.class).isUnknownLocation();
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        boolean negate = config != null
                && config.getConfig() != null
                && Boolean.parseBoolean(config.getConfig().get(NEGATE_CONFIG_KEY));
        return negate != result;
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
