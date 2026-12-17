package org.b2code.mail;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.CountryResolver;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.loginhistory.RequestUserAgentHelper;
import org.b2code.risk.ImpossibleTravelDetector;
import org.b2code.risk.NetworkClassification;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.locale.LocaleSelectorProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

@JBossLog
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class EmailHelper {

    public static final String SUBJECT_KEY = "loginFromNewIpSubject";
    public static final String TEMPLATE_NAME = "login-from-new-ip.ftl";

    /**
     * Optional rich context passed to alert email templates (network intel, impossible-travel
     * jump metadata, client info, and lookback/retention windows).
     */
    public record AlertContext(
            int retentionDays,
            int lookbackDays,
            NetworkClassification networkClassification,
            ImpossibleTravelDetector.DetectionResult impossibleTravel,
            String clientId,
            String clientName
    ) {
        public static AlertContext basic(int retentionDays, int lookbackDays) {
            return new AlertContext(
                    retentionDays,
                    lookbackDays,
                    NetworkClassification.NONE,
                    ImpossibleTravelDetector.DetectionResult.NONE,
                    null,
                    null);
        }
    }

    public static boolean sendNewIpEmail(
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            KeycloakSession session,
            UserModel user,
            RealmModel realm
    ) {
        return sendNewIpEmail(geoIpInfo, device, session, user, realm, SUBJECT_KEY, TEMPLATE_NAME, AlertContext.basic(30, 30));
    }

    public static boolean sendNewIpEmail(
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            KeycloakSession session,
            UserModel user,
            RealmModel realm,
            String subjectKey,
            String templateName,
            int retentionDays,
            int lookbackDays
    ) {
        return sendNewIpEmail(
                geoIpInfo,
                device,
                session,
                user,
                realm,
                subjectKey,
                templateName,
                AlertContext.basic(retentionDays, lookbackDays));
    }

    public static boolean sendNewIpEmail(
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            KeycloakSession session,
            UserModel user,
            RealmModel realm,
            String subjectKey,
            String templateName,
            AlertContext alertContext
    ) {
        if (user == null || user.getEmail() == null || user.getEmail().isBlank()) {
            log.debugf("Skipping new-login email because user has no email address");
            return false;
        }

        String effectiveSubject = subjectKey != null && !subjectKey.isBlank() ? subjectKey.trim() : SUBJECT_KEY;
        String effectiveTemplate = templateName != null && !templateName.isBlank() ? templateName.trim() : TEMPLATE_NAME;
        Map<String, Object> params = buildParams(
                geoIpInfo,
                device,
                RequestUserAgentHelper.extract(session),
                alertContext != null ? alertContext : AlertContext.basic(30, 30));
        return send(session, user, realm, effectiveSubject, effectiveTemplate, params);
    }

    public static Map<String, Object> buildParams(GeoIpInfo geoIpInfo, DeviceRepresentation device, String rawUserAgent) {
        return buildParams(geoIpInfo, device, rawUserAgent, AlertContext.basic(30, 30));
    }

    public static Map<String, Object> buildParams(
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            int retentionDays,
            int lookbackDays
    ) {
        return buildParams(geoIpInfo, device, rawUserAgent, AlertContext.basic(retentionDays, lookbackDays));
    }

    public static Map<String, Object> buildParams(
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            AlertContext alertContext
    ) {
        AlertContext ctx = alertContext != null ? alertContext : AlertContext.basic(30, 30);
        Map<String, Object> params = new HashMap<>();
        params.put("date", new Date(Time.currentTimeMillis()));
        params.put("ip", geoIpInfo != null && geoIpInfo.ip() != null ? geoIpInfo.ip() : "?");
        String countryCode = geoIpInfo != null && geoIpInfo.countryCode() != null ? geoIpInfo.countryCode() : "?";
        String country = geoIpInfo != null && geoIpInfo.country() != null ? geoIpInfo.country() : "?";
        String countryDe = !"?".equals(countryCode) ? CountryResolver.resolveName(countryCode, Locale.GERMAN) : null;
        params.put("country", country);
        params.put("country_de", countryDe != null && !countryDe.isBlank() ? countryDe : country);
        params.put("country_code", countryCode);
        params.put("asn", geoIpInfo != null && geoIpInfo.formattedAsn() != null ? geoIpInfo.formattedAsn() : "?");
        params.put("as_domain", geoIpInfo != null && geoIpInfo.asDomain() != null ? geoIpInfo.asDomain() : "?");
        params.put("as_name", geoIpInfo != null && geoIpInfo.asName() != null ? geoIpInfo.asName() : "?");

        String browser = device != null && device.getBrowser() != null ? device.getBrowser() : "?";
        String osName = device != null && device.getOs() != null ? device.getOs() : "?";
        String osVersion = device != null && device.getOsVersion() != null ? device.getOsVersion().trim() : "";
        String os = !"?".equals(osName) && !osVersion.isBlank() ? osName + " " + osVersion : osName;
        String deviceType = device != null && device.getDevice() != null ? device.getDevice() : "?";
        boolean isMobile = device != null && device.isMobile();

        params.put("browser", browser);
        params.put("os", os);
        params.put("os_name", osName);
        params.put("os_version", osVersion);
        params.put("device_type", deviceType);
        params.put("is_mobile", isMobile);
        params.put("userAgent", rawUserAgent != null ? rawUserAgent : "");

        int retentionDays = Math.max(0, ctx.retentionDays());
        int lookbackDays = ctx.lookbackDays() > 0 ? ctx.lookbackDays() : retentionDays;
        params.put("retention_days", retentionDays);
        params.put("lookback_days", lookbackDays);

        NetworkClassification net = ctx.networkClassification() != null
                ? ctx.networkClassification()
                : NetworkClassification.NONE;
        params.put("is_vpn", net.vpn());
        params.put("is_hosting", net.hosting());
        params.put("is_relay", net.relay());
        params.put("is_trusted", net.trusted());
        params.put("is_trusted_vpn", net.trustedVpn());
        params.put("network_type", describeNetworkType(net));

        ImpossibleTravelDetector.DetectionResult travel = ctx.impossibleTravel() != null
                ? ctx.impossibleTravel()
                : ImpossibleTravelDetector.DetectionResult.NONE;
        boolean impossibleTravel = travel.impossibleTravel();
        params.put("is_impossible_travel", impossibleTravel);
        if (impossibleTravel) {
            String prevCode = travel.previousCountryCode() != null ? travel.previousCountryCode() : "";
            String prevName = !prevCode.isBlank() ? CountryResolver.resolveName(prevCode, Locale.ENGLISH) : "";
            String prevNameDe = !prevCode.isBlank() ? CountryResolver.resolveName(prevCode, Locale.GERMAN) : "";
            long deltaSeconds = Math.max(0L, travel.deltaSeconds());
            long travelMinutes = deltaSeconds > 0L ? Math.max(1L, Math.round(deltaSeconds / 60.0)) : 0L;
            long distanceKm = Math.round(Math.max(0.0, travel.minDistanceKm()));
            long speedKmh = Double.isFinite(travel.impliedSpeedKmh())
                    ? Math.round(Math.max(0.0, travel.impliedSpeedKmh()))
                    : -1L;

            params.put("prev_country_code", prevCode);
            params.put("prev_country", prevName != null ? prevName : prevCode);
            params.put("prev_country_de", prevNameDe != null ? prevNameDe : (prevName != null ? prevName : prevCode));
            params.put("travel_seconds", deltaSeconds);
            params.put("travel_minutes", travelMinutes);
            params.put("travel_distance_km", distanceKm);
            params.put("travel_speed_kmh", speedKmh);
            params.put("travel_same_device", travel.sameDevice());
        } else {
            params.put("prev_country_code", "");
            params.put("prev_country", "");
            params.put("prev_country_de", "");
            params.put("travel_seconds", 0L);
            params.put("travel_minutes", 0L);
            params.put("travel_distance_km", 0L);
            params.put("travel_speed_kmh", 0L);
            params.put("travel_same_device", false);
        }

        String clientId = ctx.clientId() != null ? ctx.clientId().trim() : "";
        String clientName = ctx.clientName() != null && !ctx.clientName().isBlank()
                ? ctx.clientName().trim()
                : clientId;
        params.put("client_id", clientId);
        params.put("client_name", clientName);
        return params;
    }

    private static String describeNetworkType(NetworkClassification net) {
        if (net.trustedVpn()) {
            return "Campus VPN";
        }
        if (net.trusted()) {
            return "Campus";
        }
        if (net.relay()) {
            return "Privacy Relay";
        }
        if (net.vpn()) {
            return "VPN";
        }
        if (net.hosting()) {
            return "Hosting/VPS";
        }
        return "";
    }

    private static boolean send(
            KeycloakSession session,
            UserModel user,
            RealmModel realm,
            String subjectKey,
            String templateName,
            Map<String, Object> params
    ) {
        log.debugf("Sending GeoAware alert email (%s) to %s", templateName, user.getEmail());
        AuthenticationSessionModel authSession = session.getContext().getAuthenticationSession();
        String userRequestLocale = authSession != null
                ? authSession.getAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE)
                : null;
        if (userRequestLocale != null) {
            authSession.removeAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE);
        }
        try {
            EmailTemplateProvider emailProvider = session.getProvider(EmailTemplateProvider.class)
                    .setRealm(realm)
                    .setUser(user)
                    .setAuthenticationSession(authSession);
            emailProvider.send(subjectKey, Collections.emptyList(), templateName, params);
            return true;
        } catch (EmailException e) {
            log.error("Failed to send GeoAware alert email. Please check realm email settings.", e);
            return false;
        } finally {
            if (userRequestLocale != null) {
                authSession.setAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE, userRequestLocale);
            }
        }
    }
}
