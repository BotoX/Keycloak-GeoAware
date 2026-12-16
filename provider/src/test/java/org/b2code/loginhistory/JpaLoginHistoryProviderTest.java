package org.b2code.loginhistory;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.hibernate.exception.ConstraintViolationException;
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
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class JpaLoginHistoryProviderTest {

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

        when(geoIpProvider.getIpInfo("89.47.191.6")).thenReturn(
                new GeoIpInfo("89.47.191.6", "SE", "Sweden", 1653L, "sunet.se", "SUNET")
        );

        provider = new JpaLoginHistoryProvider(outerSession);
    }

    @Test
    void retriesOnConcurrentDuplicateKeyAndSucceeds() {
        AtomicInteger calls = new AtomicInteger();
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean())).thenAnswer(inv -> {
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
                eq(true)
        );
    }

    @Test
    void retriesOnMariaDbDeadlockAndSucceeds() {
        AtomicInteger calls = new AtomicInteger();
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean())).thenAnswer(inv -> {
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
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean()))
                .thenThrow(new IllegalStateException("Unexpected failure"));

        assertThrows(IllegalStateException.class,
                () -> provider.track(new DeviceRepresentation(), "Mozilla/5.0", loginEvent(), false));

        verify(txRepository, times(1)).recordLogin(any(), any(), any(), any(), any(), anyBoolean());
    }

    @Test
    void rethrowsAfterExhaustingMaxAttempts() {
        when(txRepository.recordLogin(any(), any(), any(), any(), any(), anyBoolean()))
                .thenThrow(new RuntimeException(new SQLException("Duplicate", "23000")));

        assertThrows(RuntimeException.class,
                () -> provider.track(new DeviceRepresentation(), "Mozilla/5.0", loginEvent(), false));

        verify(txRepository, times(JpaLoginHistoryProvider.MAX_RECORD_ATTEMPTS))
                .recordLogin(any(), any(), any(), any(), any(), anyBoolean());
    }

    private static Event loginEvent() {
        Event event = new Event();
        event.setUserId("user-1");
        event.setIpAddress("89.47.191.6");
        event.setTime(1797460986000L);
        return event;
    }
}
