package org.b2code.authentication;

import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.risk.ImpossibleTravelDetector;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Locale;
import java.util.Map;

public class ImpossibleTravelConditionalAuthenticator implements ConditionalAuthenticator {

    public static final String WINDOW_MINUTES_CONFIG_KEY = "windowMinutes";
    public static final String TRIGGER_ON_VPN_CONFIG_KEY = "triggerOnVpn";
    public static final String TRIGGER_ON_HOSTING_CONFIG_KEY = "triggerOnHosting";
    public static final String TRIGGER_ON_RELAY_CONFIG_KEY = "triggerOnRelay";
    public static final String NEGATE_CONFIG_KEY = "negate";

    public static final String TRAVEL_PREV_COUNTRY_AUTH_NOTE = "geoaware.travel.prev_country_code";
    public static final String TRAVEL_DELTA_SECONDS_AUTH_NOTE = "geoaware.travel.delta_seconds";
    public static final String TRAVEL_DISTANCE_KM_AUTH_NOTE = "geoaware.travel.distance_km";
    public static final String TRAVEL_SPEED_KMH_AUTH_NOTE = "geoaware.travel.speed_kmh";
    public static final String TRAVEL_SAME_DEVICE_AUTH_NOTE = "geoaware.travel.same_device";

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

        if (matched && !negate && loginHistory != null && context.getAuthenticationSession() != null) {
            ImpossibleTravelDetector.DetectionResult travel = loginHistory.evaluateImpossibleTravel(windowMinutes);
            if (travel != null && travel.impossibleTravel()) {
                storeTravelNotes(context.getAuthenticationSession(), travel);
            }
        }
        return negate != matched;
    }

    public static void storeTravelNotes(
            AuthenticationSessionModel authSession,
            ImpossibleTravelDetector.DetectionResult travel
    ) {
        if (authSession == null || travel == null || !travel.impossibleTravel()) {
            return;
        }
        if (travel.previousCountryCode() != null && !travel.previousCountryCode().isBlank()) {
            authSession.setAuthNote(TRAVEL_PREV_COUNTRY_AUTH_NOTE, travel.previousCountryCode());
        }
        authSession.setAuthNote(TRAVEL_DELTA_SECONDS_AUTH_NOTE, String.valueOf(Math.max(0L, travel.deltaSeconds())));
        authSession.setAuthNote(TRAVEL_DISTANCE_KM_AUTH_NOTE, String.format(Locale.ROOT, "%.0f", Math.max(0.0, travel.minDistanceKm())));
        if (Double.isFinite(travel.impliedSpeedKmh())) {
            authSession.setAuthNote(TRAVEL_SPEED_KMH_AUTH_NOTE, String.format(Locale.ROOT, "%.0f", Math.max(0.0, travel.impliedSpeedKmh())));
        } else {
            authSession.setAuthNote(TRAVEL_SPEED_KMH_AUTH_NOTE, "-1");
        }
        authSession.setAuthNote(TRAVEL_SAME_DEVICE_AUTH_NOTE, String.valueOf(travel.sameDevice()));
    }

    public static ImpossibleTravelDetector.DetectionResult readTravelNotes(AuthenticationSessionModel authSession) {
        if (authSession == null) {
            return ImpossibleTravelDetector.DetectionResult.NONE;
        }
        String prevCountry = authSession.getAuthNote(TRAVEL_PREV_COUNTRY_AUTH_NOTE);
        if (prevCountry == null || prevCountry.isBlank()) {
            return ImpossibleTravelDetector.DetectionResult.NONE;
        }
        long deltaSeconds = parseLong(authSession.getAuthNote(TRAVEL_DELTA_SECONDS_AUTH_NOTE), 0L);
        double distanceKm = parseDouble(authSession.getAuthNote(TRAVEL_DISTANCE_KM_AUTH_NOTE), 0.0);
        double rawSpeed = parseDouble(authSession.getAuthNote(TRAVEL_SPEED_KMH_AUTH_NOTE), 0.0);
        double speedKmh = rawSpeed < 0 ? Double.POSITIVE_INFINITY : rawSpeed;
        boolean sameDevice = Boolean.parseBoolean(authSession.getAuthNote(TRAVEL_SAME_DEVICE_AUTH_NOTE));
        return new ImpossibleTravelDetector.DetectionResult(
                true, prevCountry, deltaSeconds, distanceKm, speedKmh, sameDevice, false);
    }

    private static long parseLong(String raw, long fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static double parseDouble(String raw, double fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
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
