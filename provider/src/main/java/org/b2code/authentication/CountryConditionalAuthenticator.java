package org.b2code.authentication;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.risk.CountryGeo;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Matches when the client IP's country is NOT in the configured allowed-countries list
 * (e.g. for enforcing step-up MFA on logins outside AT/DACH/border countries).
 */
public class CountryConditionalAuthenticator implements ConditionalAuthenticator {

    public static final String ALLOWED_COUNTRIES_CONFIG_KEY = "allowedCountries";
    public static final String IGNORE_TRUSTED_CONFIG_KEY = "ignoreTrustedNetworks";
    public static final String IGNORE_RELAYS_CONFIG_KEY = "ignoreRelays";
    public static final String MATCH_UNKNOWN_COUNTRY_CONFIG_KEY = "matchUnknownCountry";
    public static final String NEGATE_CONFIG_KEY = "negate";

    public static final String DEFAULT_ALLOWED_COUNTRIES = "AT,DE,CH,SI,IT,HU,SK,CZ";

    public static final CountryConditionalAuthenticator SINGLETON = new CountryConditionalAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticatorConfigModel configModel = context.getAuthenticatorConfig();
        Map<String, String> cfg = configModel != null && configModel.getConfig() != null
                ? configModel.getConfig()
                : Map.of();

        String rawAllowed = cfg.getOrDefault(ALLOWED_COUNTRIES_CONFIG_KEY, DEFAULT_ALLOWED_COUNTRIES);
        boolean ignoreTrusted = parseBoolean(cfg.get(IGNORE_TRUSTED_CONFIG_KEY), true);
        boolean ignoreRelays = parseBoolean(cfg.get(IGNORE_RELAYS_CONFIG_KEY), false);
        boolean matchUnknownCountry = parseBoolean(cfg.get(MATCH_UNKNOWN_COUNTRY_CONFIG_KEY), true);
        boolean negate = parseBoolean(cfg.get(NEGATE_CONFIG_KEY), false);

        LoginHistoryProvider loginHistory = context.getSession().getProvider(LoginHistoryProvider.class);
        GeoIpInfo geo = loginHistory != null ? loginHistory.getCurrentGeoIpInfo() : null;

        boolean matched = evaluate(geo, context.getSession().getProvider(NetworkIntelProvider.class),
                parseCountries(rawAllowed), ignoreTrusted, ignoreRelays, matchUnknownCountry);
        return negate != matched;
    }

    static boolean evaluate(
            GeoIpInfo geo,
            NetworkIntelProvider networkIntel,
            Set<String> allowedCountries,
            boolean ignoreTrusted,
            boolean ignoreRelays,
            boolean matchUnknownCountry
    ) {
        if (geo == null) {
            return matchUnknownCountry;
        }
        if (networkIntel != null) {
            NetworkClassification classification = networkIntel.classify(geo);
            if (ignoreTrusted && classification.trusted()) {
                return false;
            }
            if (ignoreRelays && classification.relay()) {
                return false;
            }
        }
        String country = CountryGeo.normalize(geo.countryCode());
        if (country == null) {
            return matchUnknownCountry;
        }
        return !allowedCountries.contains(country);
    }

    static Set<String> parseCountries(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> set = new HashSet<>();
        for (String token : raw.split("[,;\\s]+")) {
            String normalized = token.trim().toUpperCase(Locale.ROOT);
            if (normalized.length() == 2) {
                set.add(normalized);
            }
        }
        return Set.copyOf(set);
    }

    private static boolean parseBoolean(String value, boolean defaultValue) {
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        return Boolean.parseBoolean(value.trim());
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // NOOP
    }

    @Override
    public boolean requiresUser() {
        return false;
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
