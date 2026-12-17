package org.b2code.authentication;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.PluginConstants;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.loginhistory.RequestUserAgentHelper;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

@JBossLog
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class LogAction {

    public static final String LABEL = "Log";

    public static void execute(KeycloakSession session, AuthenticationFlowContext context, String conditionLabel) {
        AuthenticatorConfigModel configModel = context.getAuthenticatorConfig();
        String authenticatorName = configModel != null && configModel.getAlias() != null && !configModel.getAlias().isBlank()
                ? configModel.getAlias()
                : (configModel != null && configModel.getId() != null
                        ? configModel.getId()
                        : IpAuthenticatorFactory.PROVIDER_ID);
        UserModel user = context.getUser();
        String ip = context.getConnection().getRemoteAddr();

        Map<String, String> details = new LinkedHashMap<>();
        details.put("reason", "Condition met in " + PluginConstants.PLUGIN_NAME);
        details.put("authenticator", authenticatorName);
        details.put("condition", conditionLabel);
        details.put("username", user.getUsername());

        addGeoInfo(session, details, ip);
        addDeviceInfo(session, details);

        EventBuilder event = context.getEvent().clone()
                .event(EventType.SEND_VERIFY_EMAIL)
                .user(user)
                .ipAddress(ip);
        details.forEach(event::detail);
        event.success();

        String detailString = details.entrySet().stream()
                .map(e -> e.getKey() + "=" + e.getValue())
                .collect(Collectors.joining(", "));
        log.infof("Condition '%s' of authenticator '%s' has been met. realm=%s, client=%s, user=%s (%s), ip=%s, %s",
                conditionLabel,
                authenticatorName,
                context.getRealm().getName(),
                context.getAuthenticationSession().getClient().getClientId(),
                user.getUsername(),
                user.getId(),
                ip,
                detailString);
    }

    private static void addGeoInfo(KeycloakSession session, Map<String, String> details, String ip) {
        try {
            GeoIpInfo info = session.getProvider(GeoIpProvider.class).getIpInfo(ip);
            if (info == null) {
                return;
            }
            addIfPresent(details, "country_code", info.countryCode());
            addIfPresent(details, "country", info.country());
            addIfPresent(details, "asn", info.formattedAsn());
            addIfPresent(details, "as_name", info.asName());
        } catch (Exception e) {
            log.debug("Could not resolve GeoIP information for log event", e);
        }
    }

    private static void addDeviceInfo(KeycloakSession session, Map<String, String> details) {
        try {
            DeviceRepresentationProvider provider = session.getProvider(DeviceRepresentationProvider.class);
            DeviceRepresentation device = provider != null ? provider.deviceRepresentation() : null;
            if (device != null) {
                addIfPresent(details, "device", device.getDevice());
                addIfPresent(details, "os", device.getOs());
                addIfPresent(details, "os_version", device.getOsVersion());
                addIfPresent(details, "browser", device.getBrowser());
            }
            addIfPresent(details, "userAgent", RequestUserAgentHelper.extract(session));
        } catch (Exception e) {
            log.debug("Could not resolve device information for log event", e);
        }
    }

    private static void addIfPresent(Map<String, String> details, String key, String value) {
        if (value != null && !value.isBlank()) {
            details.put(key, value);
        }
    }
}
