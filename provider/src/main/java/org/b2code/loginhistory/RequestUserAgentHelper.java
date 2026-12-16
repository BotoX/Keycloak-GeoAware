package org.b2code.loginhistory;

import jakarta.ws.rs.core.HttpHeaders;
import lombok.experimental.UtilityClass;
import org.b2code.persistence.entity.UserAgentEntity;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;

@UtilityClass
public class RequestUserAgentHelper {

    public static String extract(KeycloakSession session) {
        if (session == null) {
            return null;
        }
        KeycloakContext context = session.getContext();
        if (context == null || context.getRequestHeaders() == null) {
            return null;
        }
        String raw = context.getRequestHeaders().getHeaderString(HttpHeaders.USER_AGENT);
        return UserAgentEntity.normalizeUserAgent(raw);
    }
}
