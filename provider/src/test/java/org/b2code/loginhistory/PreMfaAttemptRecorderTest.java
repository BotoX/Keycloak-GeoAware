package org.b2code.loginhistory;

import jakarta.ws.rs.core.HttpHeaders;
import org.b2code.authentication.PreMfaAttemptAuthenticator;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class PreMfaAttemptRecorderTest {

    @Mock private KeycloakSession session;
    @Mock private KeycloakContext kcContext;
    @Mock private KeycloakTransactionManager txManager;
    @Mock private AuthenticationFlowContext flowContext;
    @Mock private AuthenticationSessionModel authSession;
    @Mock private ClientConnection connection;
    @Mock private HttpHeaders headers;
    @Mock private UserModel user;
    @Mock private LoginHistoryProvider loginHistoryProvider;
    @Mock private GeoIpProvider geoIpProvider;
    @Mock private DeviceRepresentationProvider deviceProvider;

    private Map<String, Object> sessionAttrs;
    private Map<String, String> authNotes;
    private List<KeycloakTransaction> afterCompletionTxs;
    private GeoIpInfo campusGeo;
    private DeviceRepresentation device;

    @BeforeEach
    void setUp() {
        sessionAttrs = new HashMap<>();
        authNotes = new HashMap<>();
        afterCompletionTxs = new ArrayList<>();
        campusGeo = new GeoIpInfo("143.50.10.10", "AT", "Austria", 1114L, "uni-graz.at", "Universitaet Graz");
        device = new DeviceRepresentation();
        device.setBrowser("Firefox/134.0");
        device.setOs("Linux");

        lenient().when(session.getAttribute(anyString())).thenAnswer(inv -> sessionAttrs.get(inv.getArgument(0)));
        lenient().doAnswer(inv -> {
            sessionAttrs.put(inv.getArgument(0), inv.getArgument(1));
            return null;
        }).when(session).setAttribute(anyString(), any());

        lenient().when(authSession.getAuthNote(anyString())).thenAnswer(inv -> authNotes.get(inv.getArgument(0)));
        lenient().doAnswer(inv -> {
            authNotes.put(inv.getArgument(0), inv.getArgument(1));
            return null;
        }).when(authSession).setAuthNote(anyString(), anyString());
        lenient().doAnswer(inv -> {
            authNotes.remove(inv.getArgument(0));
            return null;
        }).when(authSession).removeAuthNote(anyString());

        lenient().when(session.getTransactionManager()).thenReturn(txManager);
        lenient().when(txManager.isActive()).thenReturn(true);
        lenient().doAnswer(inv -> {
            KeycloakTransaction tx = inv.getArgument(0);
            tx.begin();
            afterCompletionTxs.add(tx);
            return null;
        }).when(txManager).enlistAfterCompletion(any(KeycloakTransaction.class));

        lenient().when(session.getContext()).thenReturn(kcContext);
        lenient().when(kcContext.getRequestHeaders()).thenReturn(headers);
        lenient().when(headers.getHeaderString(HttpHeaders.USER_AGENT)).thenReturn("Mozilla/5.0 Firefox/134.0");
        lenient().when(session.getProvider(LoginHistoryProvider.class)).thenReturn(loginHistoryProvider);
        lenient().when(session.getProvider(GeoIpProvider.class)).thenReturn(geoIpProvider);
        lenient().when(session.getProvider(DeviceRepresentationProvider.class)).thenReturn(deviceProvider);
        lenient().when(geoIpProvider.getIpInfo("143.50.10.10")).thenReturn(campusGeo);
        lenient().when(deviceProvider.deviceRepresentation()).thenReturn(device);

        lenient().when(flowContext.getConnection()).thenReturn(connection);
        lenient().when(flowContext.getUser()).thenReturn(user);
        lenient().when(flowContext.getAuthenticationSession()).thenReturn(authSession);
        lenient().when(connection.getRemoteAddr()).thenReturn("143.50.10.10");
        lenient().when(user.getId()).thenReturn("user-1");
    }

    @Test
    void persistsPreMfaAttemptWithoutEmailWhenFlowPausesForMfaAndReturnsMarkerOnLaterLogin() {
        new PreMfaAttemptAuthenticator(session).authenticate(flowContext);

        verify(flowContext).success();
        // Not persisted yet before transaction completion
        verify(loginHistoryProvider, never()).recordPreMfaAttempt(any(), any(), any(), any(), any(), any(), anyBoolean());
        assertEquals(1, afterCompletionTxs.size());
        assertNotNull(authNotes.get(PreMfaAttemptRecorder.PRE_MFA_MARKERS_AUTH_NOTE));

        // Request 1 ends with MFA challenge (no EventType.LOGIN) -> commits afterCompletion
        afterCompletionTxs.forEach(KeycloakTransaction::commit);

        verify(loginHistoryProvider, times(1)).recordPreMfaAttempt(
                eq("user-1"),
                any(),
                eq(campusGeo),
                eq(device),
                eq("Mozilla/5.0 Firefox/134.0"),
                isNull(),
                eq(false));

        // Request 2 (fresh KeycloakSession, same authSession) completes MFA
        sessionAttrs.clear();
        List<PreMfaAttemptRecorder.Marker> toReplace =
                PreMfaAttemptRecorder.consumeMarkersToReplace(session, authSession);
        assertEquals(1, toReplace.size());
        assertEquals("143.50.10.10", toReplace.get(0).ipAddress());
        assertNull(authNotes.get(PreMfaAttemptRecorder.PRE_MFA_MARKERS_AUTH_NOTE));
    }

    @Test
    void skipsStubWriteAndDeleteWhenLoginCompletesInSameRequest() {
        new PreMfaAttemptAuthenticator(session).authenticate(flowContext);

        // Same HTTP request finishes login immediately (e.g. Trusted Device / Passkey)
        PreMfaAttemptRecorder.markLoginCompleted(session);
        List<PreMfaAttemptRecorder.Marker> toReplace =
                PreMfaAttemptRecorder.consumeMarkersToReplace(session, authSession);

        // Current-request unpersisted marker is excluded -> 0 stub DELETEs
        assertTrue(toReplace.isEmpty());

        // Commit runs -> loginCompleted is true -> 0 stub INSERTs
        afterCompletionTxs.forEach(KeycloakTransaction::commit);
        verify(loginHistoryProvider, never()).recordPreMfaAttempt(any(), any(), any(), any(), any(), any(), anyBoolean());
    }

    @Test
    void deduplicatesTrackerAndAlertEmailIntoSinglePreMfaRowWithEmailSentTrue() {
        // Tracker runs first (emailSent=false), then IpAuthenticator sends email (emailSent=true)
        new PreMfaAttemptAuthenticator(session).authenticate(flowContext);
        PreMfaAttemptRecorder.recordDeferred(session, user, authSession, campusGeo, device, "Mozilla/5.0 Firefox/134.0", null, true);

        assertEquals(1, afterCompletionTxs.size());
        assertTrue(PreMfaAttemptRecorder.isEmailSentInCurrentRequest(session));

        afterCompletionTxs.forEach(KeycloakTransaction::commit);

        verify(loginHistoryProvider, times(1)).recordPreMfaAttempt(
                eq("user-1"),
                any(),
                eq(campusGeo),
                eq(device),
                eq("Mozilla/5.0 Firefox/134.0"),
                isNull(),
                eq(true));
    }

    @Test
    void persistsPreMfaAttemptEvenWhenDownstreamAuthenticatorRollsBack() {
        new PreMfaAttemptAuthenticator(session).authenticate(flowContext);

        afterCompletionTxs.forEach(KeycloakTransaction::rollback);

        verify(loginHistoryProvider, times(1)).recordPreMfaAttempt(
                eq("user-1"),
                any(),
                eq(campusGeo),
                eq(device),
                eq("Mozilla/5.0 Firefox/134.0"),
                isNull(),
                eq(false));
    }

    @Test
    void markerEncodeAndDecodeSupportsIpv4AndIpv6() {
        PreMfaAttemptRecorder.Marker ipv4 = new PreMfaAttemptRecorder.Marker(1766005800L, "143.50.10.10");
        assertEquals(ipv4, PreMfaAttemptRecorder.Marker.decode(ipv4.encode()));

        PreMfaAttemptRecorder.Marker ipv6 = new PreMfaAttemptRecorder.Marker(1766005801L, "2001:628:21f0::1");
        assertEquals(ipv6, PreMfaAttemptRecorder.Marker.decode(ipv6.encode()));

        List<PreMfaAttemptRecorder.Marker> parsed =
                PreMfaAttemptRecorder.parseMarkers(ipv4.encode() + "," + ipv6.encode());
        assertEquals(List.of(ipv4, ipv6), parsed);
    }
}
