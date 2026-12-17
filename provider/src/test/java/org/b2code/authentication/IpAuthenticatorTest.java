package org.b2code.authentication;

import jakarta.ws.rs.core.HttpHeaders;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.loginhistory.PreMfaAttemptRecorder;
import org.b2code.mail.EmailHelper;
import org.b2code.risk.ImpossibleTravelDetector;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.EventBuilder;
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
    @Mock private NetworkIntelProvider networkIntelProvider;
    @Mock private DeviceRepresentationProvider deviceProvider;
    @Mock private EmailTemplateProvider emailTemplateProvider;
    @Mock private EventBuilder originalEvent;

    @Test
    void executesLogAndEmailActionsWithEnrichedParamsAndRecordsPreMfaAttempt() throws Exception {
        AuthenticatorConfigModel cfgModel = new AuthenticatorConfigModel();
        cfgModel.setAlias("mybrowser user form GeoAware IP");
        cfgModel.setConfig(Map.of(
                IpAuthenticator.ACTION_CONFIG_KEY, "Log##Notification email (IP)"
        ));

        DeviceRepresentation device = new DeviceRepresentation();
        device.setBrowser("Chrome/130.0.0");
        device.setOs("Windows");
        device.setOsVersion("10");
        device.setDevice("Desktop");
        device.setMobile(false);

        GeoIpInfo geoInfo = new GeoIpInfo("193.170.1.5", "US", "United States", 8075L, "microsoft.com", "Microsoft Corporation");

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
        when(client.getClientId()).thenReturn("https_webmail.uni-graz.at");
        when(client.getName()).thenReturn("Webmail");
        when(authSession.getAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE)).thenReturn("en");
        when(authSession.getAuthNote(UnknownLocationConditionalAuthenticator.LOOKBACK_DAYS_AUTH_NOTE)).thenReturn("30");
        when(authSession.getAuthNote(ImpossibleTravelConditionalAuthenticator.TRAVEL_PREV_COUNTRY_AUTH_NOTE)).thenReturn("AT");
        when(authSession.getAuthNote(ImpossibleTravelConditionalAuthenticator.TRAVEL_DELTA_SECONDS_AUTH_NOTE)).thenReturn("720");
        when(authSession.getAuthNote(ImpossibleTravelConditionalAuthenticator.TRAVEL_DISTANCE_KM_AUTH_NOTE)).thenReturn("5383");
        when(authSession.getAuthNote(ImpossibleTravelConditionalAuthenticator.TRAVEL_SPEED_KMH_AUTH_NOTE)).thenReturn("26915");
        when(authSession.getAuthNote(ImpossibleTravelConditionalAuthenticator.TRAVEL_SAME_DEVICE_AUTH_NOTE)).thenReturn("false");

        when(session.getContext()).thenReturn(kcContext);
        when(kcContext.getRequestHeaders()).thenReturn(headers);
        when(kcContext.getAuthenticationSession()).thenReturn(authSession);
        when(headers.getHeaderString(HttpHeaders.USER_AGENT)).thenReturn("Mozilla/5.0 StudoBrowser/5.0");

        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        when(session.getProvider(GeoIpProvider.class)).thenReturn(geoIpProvider);
        when(session.getProvider(NetworkIntelProvider.class)).thenReturn(networkIntelProvider);
        when(session.getProvider(DeviceRepresentationProvider.class)).thenReturn(deviceProvider);
        when(session.getProvider(EmailTemplateProvider.class)).thenReturn(emailTemplateProvider);

        when(loginHistoryProvider.hasRecentAlertEmail("user-1", "193.170.1.5", null, "US", 60)).thenReturn(false);
        when(loginHistoryProvider.getRetentionDays()).thenReturn(90);
        when(geoIpProvider.getIpInfo("193.170.1.5")).thenReturn(geoInfo);
        when(networkIntelProvider.classify(geoInfo))
                .thenReturn(new NetworkClassification(false, false, false, false, true));
        when(deviceProvider.deviceRepresentation()).thenReturn(device);

        when(emailTemplateProvider.setRealm(realm)).thenReturn(emailTemplateProvider);
        when(emailTemplateProvider.setUser(user)).thenReturn(emailTemplateProvider);
        when(emailTemplateProvider.setAuthenticationSession(authSession)).thenReturn(emailTemplateProvider);

        new IpAuthenticator(session).authenticate(flowContext);

        // LogAction must NOT emit fake SEND_VERIFY_EMAIL events anymore
        verify(originalEvent, never()).clone();

        // Verify EmailHelper sent template with all enriched variables
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> paramsCaptor = ArgumentCaptor.forClass(Map.class);
        verify(emailTemplateProvider).send(
                eq(EmailHelper.SUBJECT_KEY),
                eq(List.of()),
                eq(EmailHelper.TEMPLATE_NAME),
                paramsCaptor.capture()
        );
        Map<String, Object> params = paramsCaptor.getValue();
        assertEquals("United States", params.get("country"));
        assertEquals("Vereinigte Staaten", params.get("country_de"));
        assertEquals("US", params.get("country_code"));
        assertEquals("AS8075", params.get("asn"));
        assertEquals("microsoft.com", params.get("as_domain"));
        assertEquals("Microsoft Corporation", params.get("as_name"));
        assertEquals("Chrome/130.0.0", params.get("browser"));
        assertEquals("Windows 10", params.get("os"));
        assertEquals("Windows", params.get("os_name"));
        assertEquals("10", params.get("os_version"));
        assertEquals("Desktop", params.get("device_type"));
        assertEquals(false, params.get("is_mobile"));
        assertEquals("Mozilla/5.0 StudoBrowser/5.0", params.get("userAgent"));
        assertEquals("193.170.1.5", params.get("ip"));
        assertEquals(90, params.get("retention_days"));
        assertEquals(30, params.get("lookback_days"));
        assertEquals(true, params.get("is_hosting"));
        assertEquals(false, params.get("is_vpn"));
        assertEquals("Hosting/VPS", params.get("network_type"));
        assertEquals(true, params.get("is_impossible_travel"));
        assertEquals("AT", params.get("prev_country_code"));
        assertEquals("Austria", params.get("prev_country"));
        assertEquals("Österreich", params.get("prev_country_de"));
        assertEquals(12L, params.get("travel_minutes"));
        assertEquals(5383L, params.get("travel_distance_km"));
        assertEquals(26915L, params.get("travel_speed_kmh"));
        assertEquals(false, params.get("travel_same_device"));
        assertEquals("https_webmail.uni-graz.at", params.get("client_id"));
        assertEquals("Webmail", params.get("client_name"));
        assertNotNull(params.get("date"));

        // Locale note stripped & restored, emailSent & preMfa marker set, and attempt persisted (no active tx in test)
        verify(authSession).removeAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE);
        verify(authSession).setAuthNote(LocaleSelectorProvider.USER_REQUEST_LOCALE, "en");
        verify(authSession).setAuthNote(IpAuthenticator.EMAIL_SENT_AUTH_NOTE, "true");
        verify(authSession).setAuthNote(eq(PreMfaAttemptRecorder.PRE_MFA_MARKERS_AUTH_NOTE), endsWith("|193.170.1.5"));
        verify(loginHistoryProvider).recordPreMfaAttempt(
                eq("user-1"),
                any(),
                eq(geoInfo),
                eq(device),
                eq("Mozilla/5.0 StudoBrowser/5.0"),
                isNull(),
                eq(true));
        verify(originalEvent).detail(IpAuthenticator.EVENT_DETAIL_EMAIL_SENT, "true");
        verify(flowContext).success();
    }

    @Test
    void suppressesDuplicateAlertEmailDuringCooldownWindow() throws Exception {
        AuthenticatorConfigModel cfgModel = new AuthenticatorConfigModel();
        cfgModel.setConfig(Map.of(
                IpAuthenticator.ACTION_CONFIG_KEY, IpAuthenticator.ACTION_SEND_EMAIL,
                IpAuthenticator.EMAIL_COOLDOWN_MINUTES_CONFIG_KEY, "60"
        ));

        GeoIpInfo geoInfo = new GeoIpInfo("185.10.20.30", "RU", "Russia", 12345L, "example.ru", "Example RU");

        when(flowContext.getAuthenticatorConfig()).thenReturn(cfgModel);
        when(flowContext.getConnection()).thenReturn(connection);
        when(flowContext.getUser()).thenReturn(user);
        when(flowContext.getAuthenticationSession()).thenReturn(authSession);
        when(connection.getRemoteAddr()).thenReturn("185.10.20.30");
        when(user.getId()).thenReturn("user-1");

        when(session.getContext()).thenReturn(kcContext);
        when(kcContext.getRequestHeaders()).thenReturn(headers);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        when(session.getProvider(GeoIpProvider.class)).thenReturn(geoIpProvider);
        when(session.getProvider(DeviceRepresentationProvider.class)).thenReturn(deviceProvider);
        when(geoIpProvider.getIpInfo("185.10.20.30")).thenReturn(geoInfo);
        when(loginHistoryProvider.hasRecentAlertEmail("user-1", "185.10.20.30", null, "RU", 60)).thenReturn(true);

        new IpAuthenticator(session).authenticate(flowContext);

        verifyNoInteractions(emailTemplateProvider);
        verify(loginHistoryProvider, never()).recordPreMfaAttempt(any(), any(), any(), any(), any(), any(), anyBoolean());
        verify(flowContext).success();
    }

    @Test
    void supportsCustomLogLabelTemplateAndFallsBackToRetentionDays() throws Exception {
        AuthenticatorConfigModel cfgModel = new AuthenticatorConfigModel();
        cfgModel.setConfig(Map.of(
                IpAuthenticator.ACTION_CONFIG_KEY, "Log##Notification email (IP)",
                IpAuthenticator.LOG_LABEL_CONFIG_KEY, "Impossible travel",
                IpAuthenticator.EMAIL_TEMPLATE_CONFIG_KEY, "impossible-travel.ftl",
                IpAuthenticator.EMAIL_SUBJECT_KEY_CONFIG_KEY, "impossibleTravelSubject",
                IpAuthenticator.EMAIL_COOLDOWN_MINUTES_CONFIG_KEY, "0",
                IpAuthenticator.RECORD_PRE_MFA_ATTEMPT_CONFIG_KEY, "false"
        ));

        GeoIpInfo geoInfo = new GeoIpInfo("193.170.1.5", "US", "United States", 1205L, "example.com", "Example");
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

        when(session.getContext()).thenReturn(kcContext);
        when(kcContext.getRequestHeaders()).thenReturn(headers);
        when(kcContext.getAuthenticationSession()).thenReturn(authSession);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        when(session.getProvider(GeoIpProvider.class)).thenReturn(geoIpProvider);
        when(session.getProvider(NetworkIntelProvider.class)).thenReturn(null);
        when(session.getProvider(DeviceRepresentationProvider.class)).thenReturn(deviceProvider);
        when(session.getProvider(EmailTemplateProvider.class)).thenReturn(emailTemplateProvider);

        when(loginHistoryProvider.getRetentionDays()).thenReturn(90);
        when(loginHistoryProvider.evaluateImpossibleTravel(0)).thenReturn(ImpossibleTravelDetector.DetectionResult.NONE);
        when(geoIpProvider.getIpInfo("193.170.1.5")).thenReturn(geoInfo);
        when(emailTemplateProvider.setRealm(realm)).thenReturn(emailTemplateProvider);
        when(emailTemplateProvider.setUser(user)).thenReturn(emailTemplateProvider);
        when(emailTemplateProvider.setAuthenticationSession(authSession)).thenReturn(emailTemplateProvider);

        new IpAuthenticator(session).authenticate(flowContext);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> paramsCaptor = ArgumentCaptor.forClass(Map.class);
        verify(emailTemplateProvider).send(
                eq("impossibleTravelSubject"),
                eq(List.of()),
                eq("impossible-travel.ftl"),
                paramsCaptor.capture()
        );
        assertEquals(90, paramsCaptor.getValue().get("retention_days"));
        assertEquals(90, paramsCaptor.getValue().get("lookback_days"));
        verify(loginHistoryProvider, never()).hasRecentAlertEmail(any(), any(), any(), any(), anyInt());
        verify(loginHistoryProvider, never()).recordPreMfaAttempt(any(), any(), any(), any(), any(), any(), anyBoolean());
        verify(flowContext).success();
    }

    @Test
    void conditionalAuthenticatorSupportsLookbackDaysAuthNoteAndNegation() {
        when(flowContext.getSession()).thenReturn(session);
        when(flowContext.getAuthenticationSession()).thenReturn(authSession);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        when(loginHistoryProvider.isUnknownLocation(0)).thenReturn(true);
        when(loginHistoryProvider.getRetentionDays()).thenReturn(90);

        assertTrue(UnknownLocationConditionalAuthenticator.SINGLETON.matchCondition(flowContext));
        verify(authSession).setAuthNote(UnknownLocationConditionalAuthenticator.LOOKBACK_DAYS_AUTH_NOTE, "90");

        AuthenticatorConfigModel lookbackCfg = new AuthenticatorConfigModel();
        lookbackCfg.setConfig(Map.of(UnknownLocationConditionalAuthenticator.LOOKBACK_DAYS_CONFIG_KEY, "30"));
        when(flowContext.getAuthenticatorConfig()).thenReturn(lookbackCfg);
        when(loginHistoryProvider.isUnknownLocation(30)).thenReturn(true);

        assertTrue(UnknownLocationConditionalAuthenticator.SINGLETON.matchCondition(flowContext));
        verify(loginHistoryProvider).isUnknownLocation(30);
        verify(authSession).setAuthNote(UnknownLocationConditionalAuthenticator.LOOKBACK_DAYS_AUTH_NOTE, "30");

        AuthenticatorConfigModel negated = new AuthenticatorConfigModel();
        negated.setConfig(Map.of(UnknownLocationConditionalAuthenticator.NEGATE_CONFIG_KEY, "true"));
        when(flowContext.getAuthenticatorConfig()).thenReturn(negated);

        assertFalse(UnknownLocationConditionalAuthenticator.SINGLETON.matchCondition(flowContext));
    }
}
