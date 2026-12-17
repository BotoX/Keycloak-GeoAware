package org.b2code.authentication;

import lombok.RequiredArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.loginhistory.DeviceCookieHelper;
import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.loginhistory.PreMfaAttemptRecorder;
import org.b2code.loginhistory.RequestUserAgentHelper;
import org.b2code.mail.EmailHelper;
import org.b2code.risk.ImpossibleTravelDetector;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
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
    public static final String EMAIL_COOLDOWN_MINUTES_CONFIG_KEY = "emailCooldownMinutes";
    public static final String RECORD_PRE_MFA_ATTEMPT_CONFIG_KEY = "recordPreMfaAttempt";

    public static final String ACTION_LOG = LogAction.LABEL;
    public static final String ACTION_SEND_EMAIL = "Notification email (IP)";

    public static final int DEFAULT_EMAIL_COOLDOWN_MINUTES = 60;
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
        GeoIpProvider geoIpProvider = session.getProvider(GeoIpProvider.class);
        GeoIpInfo geoIpInfo = geoIpProvider != null ? geoIpProvider.getIpInfo(ip) : null;
        DeviceRepresentationProvider deviceProvider = session.getProvider(DeviceRepresentationProvider.class);
        DeviceRepresentation device = deviceProvider != null ? deviceProvider.deviceRepresentation() : null;
        String rawUserAgent = RequestUserAgentHelper.extract(session);
        byte[] incomingDeviceId = DeviceCookieHelper.readDeviceId(session);

        LoginHistoryProvider loginHistory = session.getProvider(LoginHistoryProvider.class);
        UserModel user = context.getUser();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();

        int cooldownMinutes = parseCooldownMinutes(cfg.get(EMAIL_COOLDOWN_MINUTES_CONFIG_KEY));
        String countryCode = geoIpInfo != null ? geoIpInfo.countryCode() : null;
        if (cooldownMinutes > 0 && user != null
                && (PreMfaAttemptRecorder.isEmailSentInCurrentRequest(session)
                        || (loginHistory != null && loginHistory.hasRecentAlertEmail(
                                user.getId(), ip, incomingDeviceId, countryCode, cooldownMinutes)))) {
            log.debugf("Suppressing duplicate GeoAware alert email for user %s from %s (%s) within %d-minute cooldown",
                    user.getId(), ip, countryCode, cooldownMinutes);
            return;
        }

        int retentionDays = loginHistory != null ? loginHistory.getRetentionDays() : 30;
        int lookbackDays = resolveEffectiveLookbackDays(authSession, retentionDays);
        NetworkIntelProvider networkIntel = session.getProvider(NetworkIntelProvider.class);
        NetworkClassification networkClassification = networkIntel != null && geoIpInfo != null
                ? networkIntel.classify(geoIpInfo)
                : NetworkClassification.NONE;
        ImpossibleTravelDetector.DetectionResult travelResult = resolveTravelResult(authSession, loginHistory);

        ClientModel client = authSession != null ? authSession.getClient() : null;
        String clientId = client != null ? client.getClientId() : null;
        String clientName = client != null && client.getName() != null && !client.getName().isBlank()
                ? client.getName()
                : clientId;

        String subjectKey = cfg.get(EMAIL_SUBJECT_KEY_CONFIG_KEY);
        String templateName = cfg.get(EMAIL_TEMPLATE_CONFIG_KEY);
        EmailHelper.AlertContext alertContext = new EmailHelper.AlertContext(
                retentionDays,
                lookbackDays,
                networkClassification,
                travelResult,
                clientId,
                clientName);

        boolean sent = EmailHelper.sendNewIpEmail(
                geoIpInfo,
                device,
                session,
                user,
                context.getRealm(),
                subjectKey,
                templateName,
                alertContext);
        if (sent) {
            if (authSession != null) {
                authSession.setAuthNote(EMAIL_SENT_AUTH_NOTE, "true");
            }
            if (context.getEvent() != null) {
                context.getEvent().detail(EVENT_DETAIL_EMAIL_SENT, "true");
            }
            if (isRecordPreMfaAttemptEnabled(cfg) && user != null) {
                PreMfaAttemptRecorder.recordDeferred(
                        session,
                        user,
                        authSession,
                        geoIpInfo,
                        device,
                        rawUserAgent,
                        incomingDeviceId,
                        true);
            } else {
                PreMfaAttemptRecorder.markEmailSentIfPending(session);
            }
        }
    }

    private static ImpossibleTravelDetector.DetectionResult resolveTravelResult(
            AuthenticationSessionModel authSession,
            LoginHistoryProvider loginHistory
    ) {
        ImpossibleTravelDetector.DetectionResult fromNotes =
                ImpossibleTravelConditionalAuthenticator.readTravelNotes(authSession);
        if (fromNotes.impossibleTravel()) {
            return fromNotes;
        }
        if (loginHistory != null) {
            try {
                ImpossibleTravelDetector.DetectionResult evaluated = loginHistory.evaluateImpossibleTravel(0);
                if (evaluated != null && evaluated.impossibleTravel()) {
                    return evaluated;
                }
            } catch (Exception e) {
                log.debug("Could not evaluate impossible travel details for email template", e);
            }
        }
        return ImpossibleTravelDetector.DetectionResult.NONE;
    }

    static int parseCooldownMinutes(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_EMAIL_COOLDOWN_MINUTES;
        }
        try {
            return Math.max(0, Integer.parseInt(raw.trim()));
        } catch (NumberFormatException e) {
            return DEFAULT_EMAIL_COOLDOWN_MINUTES;
        }
    }

    static boolean isRecordPreMfaAttemptEnabled(Map<String, String> cfg) {
        String raw = cfg != null ? cfg.get(RECORD_PRE_MFA_ATTEMPT_CONFIG_KEY) : null;
        if (raw == null || raw.isBlank()) {
            return true;
        }
        return Boolean.parseBoolean(raw.trim());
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
