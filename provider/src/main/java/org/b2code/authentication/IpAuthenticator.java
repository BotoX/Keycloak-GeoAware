package org.b2code.authentication;

import lombok.RequiredArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.mail.EmailHelper;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

@JBossLog
@RequiredArgsConstructor
public class IpAuthenticator implements Authenticator {

    public static final String CONDITION_CONFIG_KEY = "condition";
    public static final String ACTION_CONFIG_KEY = "action";

    public static final String CONDITION_UNKNOWN_LOCATION = "Unknown location";
    public static final String CONDITION_ALWAYS = "Always";
    public static final String CONDITION_NEVER = "Never";

    public static final String ACTION_LOG = LogAction.LABEL;
    public static final String ACTION_SEND_EMAIL = "Notification email (IP)";

    public static final String EMAIL_SENT_AUTH_NOTE = "geoaware.email_sent";
    public static final String EVENT_DETAIL_EMAIL_SENT = "geoaware_email_sent";

    private final KeycloakSession session;

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticatorConfigModel configModel = context.getAuthenticatorConfig();
        Map<String, String> cfg = configModel != null && configModel.getConfig() != null
                ? configModel.getConfig()
                : Collections.emptyMap();

        String condition = cfg.getOrDefault(CONDITION_CONFIG_KEY, CONDITION_NEVER);
        if (evaluateCondition(condition)) {
            List<String> actions = parseActions(cfg.get(ACTION_CONFIG_KEY));
            for (String action : actions) {
                executeAction(action, condition, context);
            }
        }

        if (context.getStatus() == null) {
            context.success();
        }
    }

    private boolean evaluateCondition(String condition) {
        return switch (condition) {
            case CONDITION_UNKNOWN_LOCATION -> session.getProvider(LoginHistoryProvider.class).isUnknownLocation();
            case CONDITION_ALWAYS -> true;
            case CONDITION_NEVER -> false;
            default -> {
                log.warnf("Unknown GeoAware condition '%s'; defaulting to false", condition);
                yield false;
            }
        };
    }

    private void executeAction(String action, String conditionLabel, AuthenticationFlowContext context) {
        switch (action) {
            case ACTION_LOG -> LogAction.execute(session, context, conditionLabel);
            case ACTION_SEND_EMAIL -> sendWarningEmail(context);
            default -> log.warnf("Unknown GeoAware action '%s'; skipping", action);
        }
    }

    private void sendWarningEmail(AuthenticationFlowContext context) {
        String ip = context.getConnection().getRemoteAddr();
        GeoIpInfo geoIpInfo = session.getProvider(GeoIpProvider.class).getIpInfo(ip);
        DeviceRepresentationProvider deviceProvider = session.getProvider(DeviceRepresentationProvider.class);
        DeviceRepresentation device = deviceProvider != null ? deviceProvider.deviceRepresentation() : null;
        boolean sent = EmailHelper.sendNewIpEmail(geoIpInfo, device, session, context.getUser(), context.getRealm());
        if (sent) {
            if (context.getAuthenticationSession() != null) {
                context.getAuthenticationSession().setAuthNote(EMAIL_SENT_AUTH_NOTE, "true");
            }
            if (context.getEvent() != null) {
                context.getEvent().detail(EVENT_DETAIL_EMAIL_SENT, "true");
            }
        }
    }

    static List<String> parseActions(String rawActions) {
        if (rawActions == null || rawActions.isBlank()) {
            return Collections.emptyList();
        }
        return Arrays.stream(Constants.CFG_DELIMITER_PATTERN.split(rawActions))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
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
