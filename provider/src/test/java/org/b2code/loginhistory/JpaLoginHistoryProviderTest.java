package org.b2code.loginhistory;

import org.b2code.TestJaxRsRuntimeDelegate;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.b2code.persistence.repository.SharedDeviceEvaluation;
import org.b2code.risk.ImpossibleTravelPolicy;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.b2code.risk.RiskFlags;
import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.events.Event;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.representations.account.DeviceRepresentation;

import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLTransactionRollbackException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class JpaLoginHistoryProviderTest {

    @BeforeAll
    static void initJaxRs() {
        TestJaxRsRuntimeDelegate.install();
    }

    private KeycloakSession outerSession;
    private KeycloakSessionFactory sessionFactory;
    private GeoIpProvider geoIpProvider;
    private LoginRecordRepository txRepository;
    private JpaLoginHistoryProvider provider;

    @BeforeEach
    void setUp() {
        outerSession = mock(KeycloakSession.class);
        sessionFactory = mock(KeycloakSessionFactory.class);
        geoIpProvider = mock(GeoIpProvider.class);
        txRepository = mock(LoginRecordRepository.class);
        KeycloakContext context = mock(KeycloakContext.class);

        when(outerSession.getProvider(GeoIpProvider.class)).thenReturn(geoIpProvider);
        when(outerSession.getProvider(LoginRecordRepository.class)).thenReturn(txRepository);
        when(outerSession.getContext()).thenReturn(context);
        when(outerSession.getKeycloakSessionFactory()).thenReturn(sessionFactory);

        when(sessionFactory.create()).thenAnswer(inv -> {
            KeycloakSession txSession = mock(KeycloakSession.class);
            KeycloakTransactionManager txManager = mock(KeycloakTransactionManager.class);
            when(txSession.getTransactionManager()).thenReturn(txManager);
            when(txManager.isActive()).thenReturn(true);
            when(txManager.getRollbackOnly()).thenReturn(false);
            when(txSession.getProvider(LoginRecordRepository.class)).thenReturn(txRepository);
            return txSession;
        });

        when(txRepository.findRecentLogins(any(), any(), anyInt())).thenReturn(List.of());
        when(geoIpProvider.getIpInfo("89.47.191.6")).thenReturn(
                new GeoIpInfo("89.47.191.6", "SE", "Sweden", 1653L, "sunet.se", "SUNET")
        );

        provider = new JpaLoginHistoryProvider(outerSession);
    }

    @Test
    void retriesOnConcurrentDuplicateKeyAndSucceeds() {
        AtomicInteger calls = new AtomicInteger();
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean(), anyInt(), any())).thenAnswer(inv -> {
            if (calls.incrementAndGet() == 1) {
                throw new ConstraintViolationException(
                        "Duplicate entry",
                        new SQLIntegrityConstraintViolationException("Duplicate entry", "23000", 1062),
                        "uk_geoaware_user_agent_hash"
                );
            }
            return null;
        });

        Event event = loginEvent();
        provider.track(new DeviceRepresentation(), "Mozilla/5.0", event, true);

        assertEquals(2, calls.get());
        verify(txRepository, times(2)).recordLogin(
                eq("user-1"),
                eq(Instant.ofEpochMilli(event.getTime())),
                any(GeoIpInfo.class),
                any(DeviceRepresentation.class),
                eq("Mozilla/5.0"),
                eq(true),
                eq(RiskFlags.NONE),
                isNull()
        );
    }

    @Test
    void retriesOnMariaDbDeadlockAndSucceeds() {
        AtomicInteger calls = new AtomicInteger();
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean(), anyInt(), any())).thenAnswer(inv -> {
            if (calls.incrementAndGet() == 1) {
                throw new RuntimeException(
                        "Deadlock",
                        new SQLTransactionRollbackException("Deadlock found when trying to get lock", "40001", 1213)
                );
            }
            return null;
        });

        provider.track(new DeviceRepresentation(), "Mozilla/5.0", loginEvent(), false);

        assertEquals(2, calls.get());
    }

    @Test
    void doesNotRetryNonConcurrencyExceptions() {
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean(), anyInt(), any()))
                .thenThrow(new IllegalStateException("Unexpected failure"));

        assertThrows(IllegalStateException.class,
                () -> provider.track(new DeviceRepresentation(), "Mozilla/5.0", loginEvent(), false));

        verify(txRepository, times(1)).recordLogin(any(), any(), any(), any(), any(), anyBoolean(), anyInt(), any());
    }

    @Test
    void rethrowsAfterExhaustingMaxAttempts() {
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean(), anyInt(), any()))
                .thenThrow(new RuntimeException(new SQLException("Duplicate", "23000")));

        assertThrows(RuntimeException.class,
                () -> provider.track(new DeviceRepresentation(), "Mozilla/5.0", loginEvent(), false));

        verify(txRepository, times(JpaLoginHistoryProvider.MAX_RECORD_ATTEMPTS))
                .recordLogin(any(), any(), any(), any(), any(), anyBoolean(), anyInt(), any());
    }

    @Test
    void flagsImpossibleTravelAndHostingWhenRecentLoginInDistantCountry() {
        NetworkIntelProvider intel = mock(NetworkIntelProvider.class);
        when(intel.getImpossibleTravelPolicy()).thenReturn(ImpossibleTravelPolicy.DEFAULT);
        when(intel.classify(any(GeoIpInfo.class))).thenReturn(new NetworkClassification(false, false, false, false, true));
        when(intel.classify(eq("80.109.10.5"), isNull())).thenReturn(NetworkClassification.NONE);
        when(outerSession.getProvider(NetworkIntelProvider.class)).thenReturn(intel);

        Event event = loginEvent();
        Instant now = Instant.ofEpochMilli(event.getTime());
        LoginRecordEntity recentAt = LoginRecordEntity.builder()
                .id(1L)
                .userId("user-1")
                .time(now.minus(15, ChronoUnit.MINUTES))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .userAgent(UserAgentEntity.from("Mozilla/5.0 (Windows NT 10.0) Firefox/132.0", null))
                .riskFlags(RiskFlags.NONE)
                .build();
        when(txRepository.findRecentLogins(eq("user-1"), any(), anyInt())).thenReturn(List.of(recentAt));
        when(txRepository.hasCleanCountryHistoryBefore(eq("user-1"), eq("SE"), any())).thenReturn(false);

        JpaLoginHistoryProvider intelProvider = new JpaLoginHistoryProvider(outerSession);
        intelProvider.track(new DeviceRepresentation(), "Mozilla/5.0", event, false);

        verify(txRepository).recordLogin(
                eq("user-1"),
                eq(now),
                any(GeoIpInfo.class),
                any(DeviceRepresentation.class),
                eq("Mozilla/5.0"),
                eq(false),
                eq(RiskFlags.IMPOSSIBLE_TRAVEL | RiskFlags.HOSTING),
                isNull()
        );
    }

    @Test
    void isUnknownLocationReturnsFalseWhenCountryIsNull() {
        KeycloakContext ctx = outerSession.getContext();
        org.keycloak.sessions.AuthenticationSessionModel authSession = mock(org.keycloak.sessions.AuthenticationSessionModel.class);
        org.keycloak.models.UserModel user = mock(org.keycloak.models.UserModel.class);
        org.keycloak.common.ClientConnection conn = mock(org.keycloak.common.ClientConnection.class);
        when(ctx.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getAuthenticatedUser()).thenReturn(user);
        when(user.getId()).thenReturn("user-1");
        when(ctx.getConnection()).thenReturn(conn);
        when(conn.getRemoteAddr()).thenReturn("10.0.0.5");
        when(geoIpProvider.getIpInfo("10.0.0.5")).thenReturn(GeoIpInfo.empty("10.0.0.5"));

        assertFalse(provider.isUnknownLocation(), "Null/unmapped country must never trigger Unknown Location email storm");
        verify(txRepository, never()).hasCountryBeenUsed(any(), any());
        verify(txRepository, never()).hasCountryBeenUsedSince(any(), any(), any());
    }

    @Test
    void isUnknownLocationRespectsLookbackDaysAndRetentionDays() {
        KeycloakContext ctx = outerSession.getContext();
        org.keycloak.sessions.AuthenticationSessionModel authSession = mock(org.keycloak.sessions.AuthenticationSessionModel.class);
        org.keycloak.models.UserModel user = mock(org.keycloak.models.UserModel.class);
        org.keycloak.common.ClientConnection conn = mock(org.keycloak.common.ClientConnection.class);
        when(ctx.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getAuthenticatedUser()).thenReturn(user);
        when(user.getId()).thenReturn("user-1");
        when(ctx.getConnection()).thenReturn(conn);
        when(conn.getRemoteAddr()).thenReturn("89.47.191.6");

        JpaLoginHistoryProvider ninetyDayProvider = new JpaLoginHistoryProvider(
                outerSession, 2160, DeviceCookieHelper.DEFAULT_COOKIE_DAYS, SharedDevicePolicy.DEFAULT);
        assertEquals(2160, ninetyDayProvider.getRetentionHours());
        assertEquals(90, ninetyDayProvider.getRetentionDays());

        when(txRepository.hasCountryBeenUsed("user-1", "SE")).thenReturn(true);
        assertFalse(ninetyDayProvider.isUnknownLocation(0));

        when(txRepository.hasCountryBeenUsedSince(eq("user-1"), eq("SE"), any(Instant.class))).thenReturn(false);
        assertTrue(ninetyDayProvider.isUnknownLocation(30));
        verify(txRepository).hasCountryBeenUsedSince(eq("user-1"), eq("SE"), any(Instant.class));
    }

    @Test
    void isUnknownDeviceChecksCookieSharedStatusAndCleanHistory() {
        KeycloakContext ctx = outerSession.getContext();
        org.keycloak.sessions.AuthenticationSessionModel authSession = mock(org.keycloak.sessions.AuthenticationSessionModel.class);
        org.keycloak.models.UserModel user = mock(org.keycloak.models.UserModel.class);
        jakarta.ws.rs.core.HttpHeaders headers = mock(jakarta.ws.rs.core.HttpHeaders.class);
        org.keycloak.models.TokenManager tokens = mock(org.keycloak.models.TokenManager.class);
        when(ctx.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getAuthenticatedUser()).thenReturn(user);
        when(user.getId()).thenReturn("user-1");
        when(ctx.getRequestHeaders()).thenReturn(headers);
        when(outerSession.tokens()).thenReturn(tokens);

        // No cookie => unknown device
        when(headers.getCookies()).thenReturn(java.util.Map.of());
        assertTrue(provider.isUnknownDevice(0));

        // Valid cookie with clean history and not shared => known device
        String hexId = "0123456789abcdef0123456789abcdef";
        byte[] rawId = DeviceCookieHelper.parseHex(hexId);
        GeoAwareDeviceToken token = new GeoAwareDeviceToken(hexId, org.keycloak.common.util.Time.currentTime() + 3600L);
        when(headers.getCookies()).thenReturn(java.util.Map.of(
                DeviceCookieHelper.COOKIE_NAME, new jakarta.ws.rs.core.Cookie.Builder(DeviceCookieHelper.COOKIE_NAME).value("jwt").build()));
        when(tokens.decode("jwt", GeoAwareDeviceToken.class)).thenReturn(token);
        when(txRepository.evaluateSharedDeviceForLogin(eq(rawId), eq("user-1"), any(), any(), eq(2)))
                .thenReturn(new SharedDeviceEvaluation(1, 1));
        when(txRepository.hasCleanDeviceHistoryBefore(eq("user-1"), eq(rawId), isNull())).thenReturn(true);
        assertFalse(provider.isUnknownDevice(0));

        // Shared kiosk PC (>= 2 distinct people) => always unknown device
        when(txRepository.evaluateSharedDeviceForLogin(eq(rawId), eq("user-1"), any(), any(), eq(2)))
                .thenReturn(new SharedDeviceEvaluation(2, 2));
        assertTrue(provider.isUnknownDevice(0));

        // When device cookies are disabled (days <= 0) => fail-open (false)
        JpaLoginHistoryProvider disabled = new JpaLoginHistoryProvider(outerSession, 0, 2);
        assertFalse(disabled.isUnknownDevice(0));
    }

    @Test
    void trackSetsSharedDeviceBitAndBackfillsEarlierRowsOnThresholdCrossing() {
        byte[] devId = DeviceCookieHelper.parseHex("fedcba9876543210fedcba9876543210");
        when(txRepository.evaluateSharedDeviceForLogin(eq(devId), eq("user-1"), any(), any(), eq(2)))
                .thenReturn(new SharedDeviceEvaluation(1, 2));
        when(txRepository.markDeviceRowsShared(devId)).thenReturn(3);

        Event event = loginEvent();
        provider.track(new DeviceRepresentation(), "Mozilla/5.0", event, false, devId, devId);

        verify(txRepository).markDeviceRowsShared(devId);
        verify(txRepository).recordLogin(
                eq("user-1"),
                eq(Instant.ofEpochMilli(event.getTime())),
                any(GeoIpInfo.class),
                any(DeviceRepresentation.class),
                eq("Mozilla/5.0"),
                eq(false),
                eq(RiskFlags.SHARED_DEVICE),
                eq(devId)
        );
    }

    private static Event loginEvent() {
        Event event = new Event();
        event.setUserId("user-1");
        event.setIpAddress("89.47.191.6");
        event.setTime(1797460986000L);
        return event;
    }
}
