package org.b2code.authentication;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class StepUpConditionsTest {

    @Test
    void impossibleTravelConditionDelegatesConfigAndSupportsNegate() {
        AuthenticationFlowContext ctx = mock(AuthenticationFlowContext.class);
        KeycloakSession session = mock(KeycloakSession.class);
        LoginHistoryProvider loginHistory = mock(LoginHistoryProvider.class);
        AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
        configModel.setConfig(Map.of(
                ImpossibleTravelConditionalAuthenticator.WINDOW_MINUTES_CONFIG_KEY, "90",
                ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_VPN_CONFIG_KEY, "true",
                ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_HOSTING_CONFIG_KEY, "false",
                ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_RELAY_CONFIG_KEY, "true",
                ImpossibleTravelConditionalAuthenticator.NEGATE_CONFIG_KEY, "false"
        ));

        when(ctx.getSession()).thenReturn(session);
        when(ctx.getAuthenticatorConfig()).thenReturn(configModel);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistory);
        when(loginHistory.isImpossibleTravel(90, true, false, true)).thenReturn(true);

        assertTrue(ImpossibleTravelConditionalAuthenticator.SINGLETON.matchCondition(ctx));
        verify(loginHistory).isImpossibleTravel(90, true, false, true);

        configModel.setConfig(Map.of(
                ImpossibleTravelConditionalAuthenticator.WINDOW_MINUTES_CONFIG_KEY, "90",
                ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_VPN_CONFIG_KEY, "true",
                ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_RELAY_CONFIG_KEY, "true",
                ImpossibleTravelConditionalAuthenticator.NEGATE_CONFIG_KEY, "true"
        ));
        assertFalse(ImpossibleTravelConditionalAuthenticator.SINGLETON.matchCondition(ctx));
    }

    @Test
    void countryConditionMatchesOutsideAllowedListAndFailsClosedOnRelaysAndUnknownByDefault() {
        AuthenticationFlowContext ctx = mock(AuthenticationFlowContext.class);
        KeycloakSession session = mock(KeycloakSession.class);
        LoginHistoryProvider loginHistory = mock(LoginHistoryProvider.class);
        NetworkIntelProvider intel = mock(NetworkIntelProvider.class);

        AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
        configModel.setConfig(Map.of(
                CountryConditionalAuthenticator.ALLOWED_COUNTRIES_CONFIG_KEY, "AT,DE,CH"
        ));

        when(ctx.getSession()).thenReturn(session);
        when(ctx.getAuthenticatorConfig()).thenReturn(configModel);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistory);
        when(session.getProvider(NetworkIntelProvider.class)).thenReturn(intel);

        // Allowed country AT => false (no step-up)
        GeoIpInfo atGeo = new GeoIpInfo("80.109.1.1", "AT", "Austria", 8447L, "a1.net", "A1");
        when(loginHistory.getCurrentGeoIpInfo()).thenReturn(atGeo);
        when(intel.classify(atGeo)).thenReturn(NetworkClassification.NONE);
        assertFalse(CountryConditionalAuthenticator.SINGLETON.matchCondition(ctx));

        // Disallowed country US => true (require step-up MFA)
        GeoIpInfo usGeo = new GeoIpInfo("73.15.20.1", "US", "United States", 7922L, "comcast.net", "Comcast");
        when(loginHistory.getCurrentGeoIpInfo()).thenReturn(usGeo);
        when(intel.classify(usGeo)).thenReturn(NetworkClassification.NONE);
        assertTrue(CountryConditionalAuthenticator.SINGLETON.matchCondition(ctx));

        // Disallowed country US via Cloudflare WARP / Relay => STILL true by default (ignoreRelays defaults to false!)
        when(intel.classify(usGeo)).thenReturn(new NetworkClassification(false, false, true, false, false));
        assertTrue(CountryConditionalAuthenticator.SINGLETON.matchCondition(ctx));

        // Unmapped public IP (countryCode == null) => true by default (matchUnknownCountry defaults to true!)
        GeoIpInfo unknownGeo = GeoIpInfo.empty("203.0.113.5");
        when(loginHistory.getCurrentGeoIpInfo()).thenReturn(unknownGeo);
        when(intel.classify(unknownGeo)).thenReturn(NetworkClassification.NONE);
        assertTrue(CountryConditionalAuthenticator.SINGLETON.matchCondition(ctx));

        // Disallowed/unknown via trusted campus or UniVPN => false (ignoreTrusted defaults to true)
        when(loginHistory.getCurrentGeoIpInfo()).thenReturn(usGeo);
        when(intel.classify(usGeo)).thenReturn(new NetworkClassification(true, false, false, false, false));
        assertFalse(CountryConditionalAuthenticator.SINGLETON.matchCondition(ctx));

        // Explicit ignoreRelays=true opts out of relay matching
        configModel.setConfig(Map.of(
                CountryConditionalAuthenticator.ALLOWED_COUNTRIES_CONFIG_KEY, "AT,DE,CH",
                CountryConditionalAuthenticator.IGNORE_RELAYS_CONFIG_KEY, "true"
        ));
        when(intel.classify(usGeo)).thenReturn(new NetworkClassification(false, false, true, false, false));
        assertFalse(CountryConditionalAuthenticator.SINGLETON.matchCondition(ctx));
    }

    @Test
    void unknownDeviceConditionDelegatesMinAgeAndSupportsNegate() {
        AuthenticationFlowContext ctx = mock(AuthenticationFlowContext.class);
        KeycloakSession session = mock(KeycloakSession.class);
        LoginHistoryProvider loginHistory = mock(LoginHistoryProvider.class);
        AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
        configModel.setConfig(Map.of(
                UnknownDeviceConditionalAuthenticator.MIN_AGE_HOURS_CONFIG_KEY, "24",
                UnknownDeviceConditionalAuthenticator.NEGATE_CONFIG_KEY, "false"
        ));

        when(ctx.getSession()).thenReturn(session);
        when(ctx.getAuthenticatorConfig()).thenReturn(configModel);
        when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistory);
        when(loginHistory.isUnknownDevice(24)).thenReturn(true);

        assertTrue(UnknownDeviceConditionalAuthenticator.SINGLETON.matchCondition(ctx));
        verify(loginHistory).isUnknownDevice(24);

        configModel.setConfig(Map.of(
                UnknownDeviceConditionalAuthenticator.MIN_AGE_HOURS_CONFIG_KEY, "24",
                UnknownDeviceConditionalAuthenticator.NEGATE_CONFIG_KEY, "true"
        ));
        assertFalse(UnknownDeviceConditionalAuthenticator.SINGLETON.matchCondition(ctx));
    }
}
