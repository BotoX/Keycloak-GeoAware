package org.b2code.mail;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.loginhistory.RequestUserAgentHelper;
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
import java.util.Map;

@JBossLog
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class EmailHelper {

    public static final String SUBJECT_KEY = "loginFromNewIpSubject";
    public static final String TEMPLATE_NAME = "login-from-new-ip.ftl";

    public static boolean sendNewIpEmail(
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            KeycloakSession session,
            UserModel user,
            RealmModel realm
    ) {
        if (user == null || user.getEmail() == null || user.getEmail().isBlank()) {
            log.debugf("Skipping new-login email because user has no email address");
            return false;
        }

        Map<String, Object> params = buildParams(geoIpInfo, device, RequestUserAgentHelper.extract(session));
        return send(session, user, realm, params);
    }

    public static Map<String, Object> buildParams(GeoIpInfo geoIpInfo, DeviceRepresentation device, String rawUserAgent) {
        Map<String, Object> params = new HashMap<>();
        params.put("date", new Date(Time.currentTimeMillis()));
        params.put("ip", geoIpInfo != null && geoIpInfo.ip() != null ? geoIpInfo.ip() : "?");
        params.put("country", geoIpInfo != null && geoIpInfo.country() != null ? geoIpInfo.country() : "?");
        params.put("country_code", geoIpInfo != null && geoIpInfo.countryCode() != null ? geoIpInfo.countryCode() : "?");
        params.put("asn", geoIpInfo != null && geoIpInfo.formattedAsn() != null ? geoIpInfo.formattedAsn() : "?");
        params.put("as_domain", geoIpInfo != null && geoIpInfo.asDomain() != null ? geoIpInfo.asDomain() : "?");
        params.put("as_name", geoIpInfo != null && geoIpInfo.asName() != null ? geoIpInfo.asName() : "?");

        String browser = device != null && device.getBrowser() != null ? device.getBrowser() : "?";
        String os = "?";
        if (device != null && device.getOs() != null) {
            os = device.getOsVersion() != null && !device.getOsVersion().isBlank()
                    ? device.getOs() + " " + device.getOsVersion()
                    : device.getOs();
        }
        params.put("browser", browser);
        params.put("os", os);
        params.put("userAgent", rawUserAgent != null ? rawUserAgent : "");
        return params;
    }

    private static boolean send(KeycloakSession session, UserModel user, RealmModel realm, Map<String, Object> params) {
        log.debugf("Sending GeoAware alert email to %s", user.getEmail());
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
            emailProvider.send(SUBJECT_KEY, Collections.emptyList(), TEMPLATE_NAME, params);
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
