package org.b2code.authentication;

import jakarta.ws.rs.core.HttpHeaders;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.mail.EmailHelper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.locale.LocaleSelectorProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class IpAuthenticatorTest {

    @Mock private KeycloakSession session;
    @Mock private KeycloakContext kcContext;
    @Mock private AuthenticationFlowContext flowContext;
    @Mock private AuthenticationSessionModel authSession;
    @Mock private ClientConnection connection;
    @Mock private HttpHeaders headers;
    @Mock private RealmModel realm;
    @Mock private ClientModel client;
    @Mock private UserModel user;
    @Mock private LoginHistoryProvider loginHistoryProvider;
    @Mock private GeoIpProvider geoIpProvider;
    @Mock private DeviceRepresentationProvider deviceProvider;
    @Mock private EmailTemplateProvider emailTemplateProvider;
    @Mock private EventBuilder originalEvent;
    @Mock private EventBuilder clonedEvent;

    @Test
    void executesLogAndEmailActionsWhenUnknownLocationMatches() throws Exception {
        AuthenticatorConfigModel cfgModel = new AuthenticatorConfigModel();
        cfgModel.setAlias("mybrowser user form GeoAware IP");
        cfgModel.setConfig(Map.of(
                IpAuthenticator.CONDITION_CONFIG_KEY, IpAuthenticator.CONDITION_UNKNOWN_LOCATION,
                IpAuthenticator.ACTION_CONFIG_KEY, "Log##Notification email (IP)"
        ));

        DeviceRepresentation device = new DeviceRepresentation();
        device.setBrowser("Chrome/130.0.0");
        device.setOs("Windows");
        device.setOsVersion("10");
        device.setDevice("Other");

        GeoIpInfo geoInfo = new GeoIpInfo("193.170.1.5", "AT", "Austria", 1205L, "uni-graz.at", "University of Graz");

        when(flowContext.getAuthenticatorConfig()).thenReturn(cfgModel);
        when(flowContext.getConnection()).thenReturn(connection);
        when(flowContext.getUser()).thenReturn(user);
        when(flowContext.getRealm()).thenReturn(realm);
        when(flowContext.getAuthenticationSession()).thenReturn(authSession);
        when(flowContext.getEvent()).thenReturn(originalEvent);
        when(connection.getRemoteAddr()).thenReturn("193.170.1.5");
        when(user.getUsername()).thenReturn("jdoe");
        when(user.getId()).thenReturn("user-1");
        when(user.getEmail()).thenReturn("jdoe@uni-graz.at");
        when(realm.getName()).thenReturn("UniGraz");
        when(authSession.getClient()).thenReturn(client);
        when(client.getClientId()).thenReturn("test-client");
        when(authSession.getAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE)).thenReturn("en");

        when(session.getContext()).thenReturn(kcContext);
        when(kcContext.getRequestHeaders()).thenReturn(headers);
        when(kcContext.getAuthenticationSession()).thenReturn(authSession);
        when(headers.getHeaderString(HttpHeaders.USER_AGENT)).thenReturn("Mozilla/5.0 StudoBrowser/5.0");

        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        when(session.getProvider(GeoIpProvider.class)).thenReturn(geoIpProvider);
        when(session.getProvider(DeviceRepresentationProvider.class)).thenReturn(deviceProvider);
        when(session.getProvider(EmailTemplateProvider.class)).thenReturn(emailTemplateProvider);

        when(loginHistoryProvider.isUnknownLocation()).thenReturn(true);
        when(geoIpProvider.getIpInfo("193.170.1.5")).thenReturn(geoInfo);
        when(deviceProvider.deviceRepresentation()).thenReturn(device);

        when(originalEvent.clone()).thenReturn(clonedEvent);
        when(clonedEvent.event(any())).thenReturn(clonedEvent);
        when(clonedEvent.user(any(UserModel.class))).thenReturn(clonedEvent);
        when(clonedEvent.ipAddress(anyString())).thenReturn(clonedEvent);
        when(clonedEvent.detail(anyString(), anyString())).thenReturn(clonedEvent);

        when(emailTemplateProvider.setRealm(realm)).thenReturn(emailTemplateProvider);
        when(emailTemplateProvider.setUser(user)).thenReturn(emailTemplateProvider);
        when(emailTemplateProvider.setAuthenticationSession(authSession)).thenReturn(emailTemplateProvider);

        new IpAuthenticator(session).authenticate(flowContext);

        // Verify LogAction emitted SEND_VERIFY_EMAIL event
        verify(clonedEvent).event(EventType.SEND_VERIFY_EMAIL);
        verify(clonedEvent).detail("country_code", "AT");
        verify(clonedEvent).detail("asn", "AS1205");
        verify(clonedEvent).detail("userAgent", "Mozilla/5.0 StudoBrowser/5.0");
        verify(clonedEvent).success();

        // Verify EmailHelper sent template with all variables required by opt/email/login-from-new-ip.ftl
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> paramsCaptor = ArgumentCaptor.forClass(Map.class);
        verify(emailTemplateProvider).send(
                eq(EmailHelper.SUBJECT_KEY),
                eq(List.of()),
                eq(EmailHelper.TEMPLATE_NAME),
                paramsCaptor.capture()
        );
        Map<String, Object> params = paramsCaptor.getValue();
        assertEquals("Austria", params.get("country"));
        assertEquals("AT", params.get("country_code"));
        assertEquals("AS1205", params.get("asn"));
        assertEquals("uni-graz.at", params.get("as_domain"));
        assertEquals("University of Graz", params.get("as_name"));
        assertEquals("Chrome/130.0.0", params.get("browser"));
        assertEquals("Windows 10", params.get("os"));
        assertEquals("Mozilla/5.0 StudoBrowser/5.0", params.get("userAgent"));
        assertEquals("193.170.1.5", params.get("ip"));
        assertNotNull(params.get("date"));

        // Locale note must be stripped during send and restored afterward, and emailSent markers set
        verify(authSession).removeAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE);
        verify(authSession).setAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE, "en");
        verify(authSession).setAuthNote(IpAuthenticator.EMAIL_SENT_AUTH_NOTE, "true");
        verify(originalEvent).detail(IpAuthenticator.EVENT_DETAIL_EMAIL_SENT, "true");
        verify(flowContext).success();
    }

    @Test
    void doesNothingWhenLocationIsKnown() {
        AuthenticatorConfigModel cfgModel = new AuthenticatorConfigModel();
        cfgModel.setConfig(Map.of(
                IpAuthenticator.CONDITION_CONFIG_KEY, IpAuthenticator.CONDITION_UNKNOWN_LOCATION,
                IpAuthenticator.ACTION_CONFIG_KEY, "Log##Notification email (IP)"
        ));

        when(flowContext.getAuthenticatorConfig()).thenReturn(cfgModel);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        when(loginHistoryProvider.isUnknownLocation()).thenReturn(false);

        new IpAuthenticator(session).authenticate(flowContext);

        verifyNoInteractions(emailTemplateProvider, geoIpProvider);
        verify(flowContext).success();
    }

    @Test
    void conditionalAuthenticatorSupportsNegation() {
        when(flowContext.getSession()).thenReturn(session);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        when(loginHistoryProvider.isUnknownLocation()).thenReturn(true);

        assertTrue(UnknownLocationConditionalAuthenticator.SINGLETON.matchCondition(flowContext));

        AuthenticatorConfigModel negated = new AuthenticatorConfigModel();
        negated.setConfig(Map.of(UnknownLocationConditionalAuthenticator.NEGATE_CONFIG_KEY, "true"));
        when(flowContext.getAuthenticatorConfig()).thenReturn(negated);

        assertFalse(UnknownLocationConditionalAuthenticator.SINGLETON.matchCondition(flowContext));
    }
}
