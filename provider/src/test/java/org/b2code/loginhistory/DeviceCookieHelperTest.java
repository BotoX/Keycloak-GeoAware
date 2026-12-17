package org.b2code.loginhistory;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.UriBuilder;
import org.b2code.TestJaxRsRuntimeDelegate;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.common.ClientConnection;
import org.keycloak.common.enums.SslRequired;
import org.keycloak.common.util.Time;
import org.keycloak.events.Event;
import org.keycloak.http.HttpResponse;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.models.TokenManager;
import org.mockito.ArgumentCaptor;

import java.net.URI;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class DeviceCookieHelperTest {

    @BeforeAll
    static void initJaxRs() {
        TestJaxRsRuntimeDelegate.install();
    }

    @Test
    void parsesAndFormats16ByteHexIds() {
        String hex = "0123456789abcdef0123456789abcdef";
        byte[] parsed = DeviceCookieHelper.parseHex(hex.toUpperCase());
        assertNotNull(parsed);
        assertEquals(16, parsed.length);
        assertEquals(hex, DeviceCookieHelper.formatHex(parsed));

        assertNull(DeviceCookieHelper.parseHex(null));
        assertNull(DeviceCookieHelper.parseHex("short"));
        assertNull(DeviceCookieHelper.parseHex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
        assertNull(DeviceCookieHelper.formatHex(new byte[8]));
    }

    @Test
    void mintsFreshCookieOnBrowserLoginWithNullIncomingId() {
        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakContext context = mock(KeycloakContext.class);
        RealmModel realm = mock(RealmModel.class);
        HttpHeaders headers = mock(HttpHeaders.class);
        HttpResponse response = mock(HttpResponse.class);
        TokenManager tokens = mock(TokenManager.class);
        KeycloakUriInfo uriInfo = mock(KeycloakUriInfo.class);
        ClientConnection connection = mock(ClientConnection.class);

        when(session.getContext()).thenReturn(context);
        when(session.tokens()).thenReturn(tokens);
        when(context.getRealm()).thenReturn(realm);
        when(context.getRequestHeaders()).thenReturn(headers);
        when(context.getHttpResponse()).thenReturn(response);
        when(context.getUri()).thenReturn(uriInfo);
        when(context.getConnection()).thenReturn(connection);
        when(realm.getName()).thenReturn("UniGraz");
        when(realm.getSslRequired()).thenReturn(SslRequired.ALL);
        when(headers.getCookies()).thenReturn(Map.of());
        when(uriInfo.getBaseUriBuilder()).thenAnswer(inv -> UriBuilder.fromUri(URI.create("https://login.uni-graz.at/auth")));
        when(tokens.encode(any(GeoAwareDeviceToken.class))).thenReturn("signed-jwt-value");

        Event event = new Event();
        event.setDetails(Map.of("auth_method", "openid-connect"));

        DeviceCookieHelper.CookieState state = DeviceCookieHelper.resolveOrIssue(session, event, 90);
        assertNull(state.incomingDeviceId(), "First browser login must evaluate as unrecognized browser");
        assertNotNull(state.effectiveDeviceId(), "Freshly minted device ID must be returned for persistence");
        assertEquals(16, state.effectiveDeviceId().length);

        ArgumentCaptor<NewCookie> cookieCaptor = ArgumentCaptor.forClass(NewCookie.class);
        verify(response).setCookieIfAbsent(cookieCaptor.capture());
        NewCookie issued = cookieCaptor.getValue();
        assertEquals(DeviceCookieHelper.COOKIE_NAME, issued.getName());
        assertEquals("signed-jwt-value", issued.getValue());
        assertEquals("/auth/realms/UniGraz/", issued.getPath());
        assertEquals(90 * 86_400, issued.getMaxAge());
        assertTrue(issued.isHttpOnly());
        assertTrue(issued.isSecure());
        assertEquals(NewCookie.SameSite.NONE, issued.getSameSite());
    }

    @Test
    void reusesFreshCookieAndRefreshesPastHalfLife() {
        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakContext context = mock(KeycloakContext.class);
        RealmModel realm = mock(RealmModel.class);
        HttpHeaders headers = mock(HttpHeaders.class);
        HttpResponse response = mock(HttpResponse.class);
        TokenManager tokens = mock(TokenManager.class);
        KeycloakUriInfo uriInfo = mock(KeycloakUriInfo.class);
        ClientConnection connection = mock(ClientConnection.class);

        when(session.getContext()).thenReturn(context);
        when(session.tokens()).thenReturn(tokens);
        when(context.getRealm()).thenReturn(realm);
        when(context.getRequestHeaders()).thenReturn(headers);
        when(context.getHttpResponse()).thenReturn(response);
        when(context.getUri()).thenReturn(uriInfo);
        when(context.getConnection()).thenReturn(connection);
        when(realm.getName()).thenReturn("UniGraz");
        when(realm.getSslRequired()).thenReturn(SslRequired.NONE);
        when(uriInfo.getBaseUriBuilder()).thenAnswer(inv -> UriBuilder.fromUri(URI.create("http://localhost:8000/auth")));
        when(tokens.encode(any(GeoAwareDeviceToken.class))).thenReturn("refreshed-jwt");

        String hexId = "abcdef0123456789abcdef0123456789";
        Cookie reqCookie = new Cookie.Builder(DeviceCookieHelper.COOKIE_NAME).value("existing-jwt").build();
        when(headers.getCookies()).thenReturn(Map.of(DeviceCookieHelper.COOKIE_NAME, reqCookie));

        // 80 days remaining (> half of 90 days) => reuse without re-issuing Set-Cookie
        GeoAwareDeviceToken freshToken = new GeoAwareDeviceToken(hexId, Time.currentTime() + 80L * 86_400L);
        when(tokens.decode(eq("existing-jwt"), eq(GeoAwareDeviceToken.class))).thenReturn(freshToken);
        DeviceCookieHelper.CookieState stateFresh = DeviceCookieHelper.resolveOrIssue(session, new Event(), 90);
        assertEquals(hexId, DeviceCookieHelper.formatHex(stateFresh.incomingDeviceId()));
        assertEquals(hexId, DeviceCookieHelper.formatHex(stateFresh.effectiveDeviceId()));
        verify(response, never()).setCookieIfAbsent(any());

        // 10 days remaining (< half of 90 days) => sliding refresh keeping same ID, SameSite=Lax on HTTP
        GeoAwareDeviceToken agingToken = new GeoAwareDeviceToken(hexId, Time.currentTime() + 10L * 86_400L);
        when(tokens.decode(eq("existing-jwt"), eq(GeoAwareDeviceToken.class))).thenReturn(agingToken);
        DeviceCookieHelper.CookieState stateRefreshed = DeviceCookieHelper.resolveOrIssue(session, new Event(), 90);
        assertEquals(hexId, DeviceCookieHelper.formatHex(stateRefreshed.incomingDeviceId()));
        assertEquals(hexId, DeviceCookieHelper.formatHex(stateRefreshed.effectiveDeviceId()));
        ArgumentCaptor<NewCookie> refreshedCaptor = ArgumentCaptor.forClass(NewCookie.class);
        verify(response).setCookieIfAbsent(refreshedCaptor.capture());
        assertFalse(refreshedCaptor.getValue().isSecure());
        assertEquals(NewCookie.SameSite.LAX, refreshedCaptor.getValue().getSameSite());
    }

    @Test
    void skipsDirectGrantAndRejectsWrongTypeOrExpiredCookie() {
        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakContext context = mock(KeycloakContext.class);
        RealmModel realm = mock(RealmModel.class);
        HttpHeaders headers = mock(HttpHeaders.class);
        HttpResponse response = mock(HttpResponse.class);
        TokenManager tokens = mock(TokenManager.class);

        when(session.getContext()).thenReturn(context);
        when(session.tokens()).thenReturn(tokens);
        when(context.getRealm()).thenReturn(realm);
        when(context.getRequestHeaders()).thenReturn(headers);
        when(context.getHttpResponse()).thenReturn(response);

        Event directGrant = new Event();
        directGrant.setDetails(Map.of("grant_type", "password"));
        DeviceCookieHelper.CookieState dgState = DeviceCookieHelper.resolveOrIssue(session, directGrant, 90);
        assertNull(dgState.incomingDeviceId());
        assertNull(dgState.effectiveDeviceId());
        verify(response, never()).setCookieIfAbsent(any());

        // Disabled via cookieDays=0
        DeviceCookieHelper.CookieState disabledState = DeviceCookieHelper.resolveOrIssue(session, new Event(), 0);
        assertNull(disabledState.effectiveDeviceId());

        // Wrong token type or expired token must be ignored on read
        Cookie cookie = new Cookie.Builder(DeviceCookieHelper.COOKIE_NAME).value("bad").build();
        when(headers.getCookies()).thenReturn(Map.of(DeviceCookieHelper.COOKIE_NAME, cookie));

        GeoAwareDeviceToken wrongType = new GeoAwareDeviceToken("0123456789abcdef0123456789abcdef", Time.currentTime() + 3600L);
        wrongType.type("OTHER");
        when(tokens.decode("bad", GeoAwareDeviceToken.class)).thenReturn(wrongType);
        assertNull(DeviceCookieHelper.readDeviceId(session));

        GeoAwareDeviceToken expired = new GeoAwareDeviceToken("0123456789abcdef0123456789abcdef", Time.currentTime() - 10L);
        when(tokens.decode("bad", GeoAwareDeviceToken.class)).thenReturn(expired);
        assertNull(DeviceCookieHelper.readDeviceId(session));
    }
}
