package org.b2code.loginhistory;

import jakarta.persistence.EntityExistsException;
import jakarta.persistence.PessimisticLockException;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.hibernate.exception.ConstraintViolationException;
import org.hibernate.exception.LockAcquisitionException;
import org.keycloak.events.Event;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLTransactionRollbackException;
import java.time.Instant;

@JBossLog
public class JpaLoginHistoryProvider implements LoginHistoryProvider {

    static final int MAX_RECORD_ATTEMPTS = 3;

    private final KeycloakSession session;
    private final GeoIpProvider geoIpProvider;
    private final LoginRecordRepository loginRecordRepository;

    public JpaLoginHistoryProvider(KeycloakSession session) {
        this.session = session;
        this.geoIpProvider = session.getProvider(GeoIpProvider.class);
        this.loginRecordRepository = session.getProvider(LoginRecordRepository.class);
        checkEventListenerConfigured();
    }

    @Override
    public void track(DeviceRepresentation device, String rawUserAgent, Event event, boolean emailSent) {
        if (event == null || event.getUserId() == null) {
            return;
        }
        GeoIpInfo geoIpInfo = geoIpProvider.getIpInfo(event.getIpAddress());
        Instant timestamp = Instant.ofEpochMilli(event.getTime());

        for (int attempt = 1; attempt <= MAX_RECORD_ATTEMPTS; attempt++) {
            try {
                KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), txSession -> {
                    txSession.getProvider(LoginRecordRepository.class)
                            .recordLogin(event.getUserId(), timestamp, geoIpInfo, device, rawUserAgent, emailSent);
                    log.debugf("Tracked login for user %s from %s (%s, emailSent=%s)",
                            event.getUserId(), geoIpInfo.ip(), geoIpInfo.countryCode(), emailSent);
                });
                return;
            } catch (RuntimeException e) {
                if (attempt < MAX_RECORD_ATTEMPTS && isRetryableConcurrencyError(e)) {
                    log.debugf("Concurrent lookup insert while tracking login for user %s (attempt %d/%d), retrying",
                            event.getUserId(), attempt, MAX_RECORD_ATTEMPTS);
                    continue;
                }
                throw e;
            }
        }
    }

    static boolean isRetryableConcurrencyError(Throwable throwable) {
        Throwable current = throwable;
        for (int depth = 0; current != null && depth < 16; depth++) {
            if (current instanceof ConstraintViolationException
                    || current instanceof LockAcquisitionException
                    || current instanceof EntityExistsException
                    || current instanceof PessimisticLockException
                    || current instanceof ModelDuplicateException
                    || current instanceof SQLIntegrityConstraintViolationException
                    || current instanceof SQLTransactionRollbackException) {
                return true;
            }
            if (current instanceof SQLException sqlEx) {
                String state = sqlEx.getSQLState();
                if (state != null && (state.startsWith("23") || "40001".equals(state))) {
                    return true;
                }
            }
            current = current.getCause();
        }
        return false;
    }

    @Override
    public boolean isUnknownLocation() {
        String userId = getAuthenticatedUserId();
        if (userId == null) {
            return false;
        }
        String ip = session.getContext().getConnection().getRemoteAddr();
        GeoIpInfo geoIpInfo = geoIpProvider.getIpInfo(ip);
        return !loginRecordRepository.hasCountryBeenUsed(userId, geoIpInfo.countryCode());
    }

    private String getAuthenticatedUserId() {
        AuthenticationSessionModel authSession = session.getContext().getAuthenticationSession();
        if (authSession != null && authSession.getAuthenticatedUser() != null) {
            return authSession.getAuthenticatedUser().getId();
        }
        return null;
    }

    private void checkEventListenerConfigured() {
        RealmModel realm = session.getContext() != null ? session.getContext().getRealm() : null;
        if (realm == null) {
            return;
        }
        boolean configured = realm.getEventsListenersStream()
                .anyMatch(LoginTrackerEventListenerProviderFactory.ID::equals);
        if (!configured) {
            log.errorf("The '%s' event listener is not configured for realm '%s'. Login history tracking will not work properly!",
                    LoginTrackerEventListenerProviderFactory.ID, realm.getName());
        }
    }

    @Override
    public void close() {
        // NOOP
    }
}
