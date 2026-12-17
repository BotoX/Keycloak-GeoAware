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
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Pure action authenticator executed inside a Keycloak conditional flow (gated by
 * {@code Condition - GeoAware Unknown location}, {@code Condition - GeoAware Unknown device},
 * {@code Condition - GeoAware Impossible travel}, etc.).
 */
@JBossLog
@RequiredArgsConstructor
public class IpAuthenticator implements Authenticator {

    public static final String ACTION_CONFIG_KEY = "action";
    public static final String LOG_LABEL_CONFIG_KEY = "logLabel";
    public static final String EMAIL_TEMPLATE_CONFIG_KEY = "emailTemplate";
    public static final String EMAIL_SUBJECT_KEY_CONFIG_KEY = "emailSubjectKey";

    public static final String ACTION_LOG = LogAction.LABEL;
    public static final String ACTION_SEND_EMAIL = "Notification email (IP)";

    public static final String DEFAULT_LOG_LABEL = "Flow condition";
    public static final String EMAIL_SENT_AUTH_NOTE = "geoaware.email_sent";
    public static final String EVENT_DETAIL_EMAIL_SENT = "geoaware_email_sent";

    private final KeycloakSession session;

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticatorConfigModel configModel = context.getAuthenticatorConfig();
        Map<String, String> cfg = configModel != null && configModel.getConfig() != null
                ? configModel.getConfig()
                : Collections.emptyMap();

        String logLabel = resolveLogLabel(cfg, configModel);
        List<String> actions = parseActions(cfg.get(ACTION_CONFIG_KEY));
        for (String action : actions) {
            executeAction(action, logLabel, cfg, context);
        }

        if (context.getStatus() == null) {
            context.success();
        }
    }

    private void executeAction(
            String action,
            String logLabel,
            Map<String, String> cfg,
            AuthenticationFlowContext context
    ) {
        switch (action) {
            case ACTION_LOG -> LogAction.execute(session, context, logLabel);
            case ACTION_SEND_EMAIL -> sendWarningEmail(context, cfg);
            default -> log.warnf("Unknown GeoAware action '%s'; skipping", action);
        }
    }

    private void sendWarningEmail(AuthenticationFlowContext context, Map<String, String> cfg) {
        String ip = context.getConnection().getRemoteAddr();
        GeoIpInfo geoIpInfo = session.getProvider(GeoIpProvider.class).getIpInfo(ip);
        DeviceRepresentationProvider deviceProvider = session.getProvider(DeviceRepresentationProvider.class);
        DeviceRepresentation device = deviceProvider != null ? deviceProvider.deviceRepresentation() : null;

        LoginHistoryProvider loginHistory = session.getProvider(LoginHistoryProvider.class);
        int retentionDays = loginHistory != null ? loginHistory.getRetentionDays() : 30;
        int lookbackDays = resolveEffectiveLookbackDays(context.getAuthenticationSession(), retentionDays);
        String subjectKey = cfg.get(EMAIL_SUBJECT_KEY_CONFIG_KEY);
        String templateName = cfg.get(EMAIL_TEMPLATE_CONFIG_KEY);

        boolean sent = EmailHelper.sendNewIpEmail(
                geoIpInfo,
                device,
                session,
                context.getUser(),
                context.getRealm(),
                subjectKey,
                templateName,
                retentionDays,
                lookbackDays);
        if (sent) {
            if (context.getAuthenticationSession() != null) {
                context.getAuthenticationSession().setAuthNote(EMAIL_SENT_AUTH_NOTE, "true");
            }
            if (context.getEvent() != null) {
                context.getEvent().detail(EVENT_DETAIL_EMAIL_SENT, "true");
            }
        }
    }

    private static String resolveLogLabel(Map<String, String> cfg, AuthenticatorConfigModel configModel) {
        String configured = cfg.get(LOG_LABEL_CONFIG_KEY);
        if (configured != null && !configured.isBlank()) {
            return configured.trim();
        }
        if (configModel != null && configModel.getAlias() != null && !configModel.getAlias().isBlank()) {
            return configModel.getAlias().trim();
        }
        return DEFAULT_LOG_LABEL;
    }

    private static int resolveEffectiveLookbackDays(AuthenticationSessionModel authSession, int retentionDays) {
        if (authSession != null) {
            String note = authSession.getAuthNote(UnknownLocationConditionalAuthenticator.LOOKBACK_DAYS_AUTH_NOTE);
            int parsed = UnknownLocationConditionalAuthenticator.parseLookbackDays(note);
            if (parsed > 0) {
                return parsed;
            }
        }
        return retentionDays;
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
