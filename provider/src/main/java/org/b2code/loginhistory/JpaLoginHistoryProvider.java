package org.b2code.loginhistory;

import jakarta.persistence.EntityExistsException;
import jakarta.persistence.PessimisticLockException;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.b2code.risk.DeviceFingerprint;
import org.b2code.risk.ImpossibleTravelDetector;
import org.b2code.risk.ImpossibleTravelPolicy;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.b2code.risk.RiskFlags;
import org.hibernate.exception.ConstraintViolationException;
import org.hibernate.exception.LockAcquisitionException;
import org.keycloak.common.util.Time;
import org.keycloak.device.DeviceRepresentationProvider;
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
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

@JBossLog
public class JpaLoginHistoryProvider implements LoginHistoryProvider {

    static final int MAX_RECORD_ATTEMPTS = 3;
    static final int RECENT_LOGINS_LOOKBACK_LIMIT = 50;

    private final KeycloakSession session;
    private final GeoIpProvider geoIpProvider;
    private final LoginRecordRepository loginRecordRepository;
    private final NetworkIntelProvider networkIntelProvider;
    private final int deviceCookieDays;
    private final int sharedDeviceUserThreshold;

    public JpaLoginHistoryProvider(KeycloakSession session) {
        this(session, DeviceCookieHelper.DEFAULT_COOKIE_DAYS, DeviceCookieHelper.DEFAULT_SHARED_DEVICE_USER_THRESHOLD);
    }

    public JpaLoginHistoryProvider(KeycloakSession session, int deviceCookieDays, int sharedDeviceUserThreshold) {
        this.session = session;
        this.geoIpProvider = session.getProvider(GeoIpProvider.class);
        this.loginRecordRepository = session.getProvider(LoginRecordRepository.class);
        this.networkIntelProvider = session.getProvider(NetworkIntelProvider.class);
        this.deviceCookieDays = deviceCookieDays;
        this.sharedDeviceUserThreshold = sharedDeviceUserThreshold;
        checkEventListenerConfigured();
    }

    @Override
    public DeviceCookieHelper.CookieState resolveOrIssueDeviceCookie(Event event) {
        return DeviceCookieHelper.resolveOrIssue(session, event, deviceCookieDays);
    }

    @Override
    public void track(
            DeviceRepresentation device,
            String rawUserAgent,
            Event event,
            boolean emailSent,
            byte[] incomingDeviceId,
            byte[] effectiveDeviceId
    ) {
        if (event == null || event.getUserId() == null) {
            return;
        }
        GeoIpInfo geoIpInfo = geoIpProvider.getIpInfo(event.getIpAddress());
        Instant timestamp = Instant.ofEpochMilli(event.getTime());
        NetworkClassification classification = networkIntelProvider != null
                ? networkIntelProvider.classify(geoIpInfo)
                : NetworkClassification.NONE;
        int baseRiskFlags = classification.toRiskFlags();
        ImpossibleTravelPolicy basePolicy = networkIntelProvider != null
                ? networkIntelProvider.getImpossibleTravelPolicy()
                : ImpossibleTravelPolicy.DEFAULT;
        byte[] normalizedIncomingId = (incomingDeviceId != null && incomingDeviceId.length == DeviceCookieHelper.DEVICE_ID_BYTES)
                ? incomingDeviceId
                : null;
        byte[] normalizedEffectiveId = (effectiveDeviceId != null && effectiveDeviceId.length == DeviceCookieHelper.DEVICE_ID_BYTES)
                ? effectiveDeviceId
                : null;

        for (int attempt = 1; attempt <= MAX_RECORD_ATTEMPTS; attempt++) {
            try {
                KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), txSession -> {
                    LoginRecordRepository txRepo = txSession.getProvider(LoginRecordRepository.class);
                    NetworkIntelProvider txIntel = txSession.getProvider(NetworkIntelProvider.class);
                    NetworkIntelProvider effectiveIntel = txIntel != null ? txIntel : networkIntelProvider;
                    ImpossibleTravelPolicy policy = effectiveIntel != null
                            ? effectiveIntel.getImpossibleTravelPolicy()
                            : basePolicy;
                    int riskFlags = baseRiskFlags;

                    boolean sharedDevice = isSharedDevice(txRepo, normalizedIncomingId);
                    DeviceFingerprint currentDevice = DeviceFingerprint.from(
                            rawUserAgent, device, normalizedIncomingId, sharedDevice);

                    Instant lookbackStart = timestamp.minus(Duration.ofMinutes(Math.max(1, policy.maxLookbackMinutes())));
                    List<LoginRecordEntity> recent = txRepo.findRecentLogins(
                            event.getUserId(), lookbackStart, RECENT_LOGINS_LOOKBACK_LIMIT);
                    ImpossibleTravelDetector.DetectionResult travel = ImpossibleTravelDetector.evaluate(
                            geoIpInfo,
                            timestamp,
                            classification,
                            currentDevice,
                            recent,
                            effectiveIntel,
                            policy.withSuppressOnVpn(true), // VPN suppresses IMPOSSIBLE_TRAVEL flag while keeping VPN flag
                            country -> policy.familiarCountryMinAgeHours() > 0 && txRepo.hasCleanCountryHistoryBefore(
                                    event.getUserId(),
                                    country,
                                    timestamp.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                            ),
                            (asn, country) -> policy.familiarCountryMinAgeHours() > 0 && txRepo.hasCleanAsnHistoryBefore(
                                    event.getUserId(),
                                    asn,
                                    country,
                                    timestamp.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                            ),
                            () -> currentDevice.hasPersonalDeviceId()
                                    && policy.familiarCountryMinAgeHours() > 0
                                    && txRepo.hasCleanDeviceHistoryBefore(
                                            event.getUserId(),
                                            normalizedIncomingId,
                                            timestamp.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                                    )
                    );
                    if (travel.impossibleTravel()) {
                        riskFlags |= RiskFlags.IMPOSSIBLE_TRAVEL;
                        String speedLabel = Double.isFinite(travel.impliedSpeedKmh())
                                ? String.format(Locale.ROOT, "%.0fkm/h", travel.impliedSpeedKmh())
                                : "instant";
                        log.warnf("GeoAware impossible travel detected: userId=%s, fromCountry=%s, toCountry=%s, minDistanceKm=%.0f, deltaSeconds=%d, impliedSpeed=%s, sameDevice=%s, familiarCountry=%s, ip=%s, asn=%s",
                                event.getUserId(),
                                travel.previousCountryCode(),
                                geoIpInfo.countryCode(),
                                travel.minDistanceKm(),
                                travel.deltaSeconds(),
                                speedLabel,
                                travel.sameDevice(),
                                travel.familiarCountry(),
                                geoIpInfo.ip(),
                                geoIpInfo.formattedAsn());
                    }

                    txRepo.recordLogin(
                            event.getUserId(),
                            timestamp,
                            geoIpInfo,
                            device,
                            rawUserAgent,
                            emailSent,
                            riskFlags,
                            normalizedEffectiveId);
                    log.debugf("Tracked login for user %s from %s (%s, emailSent=%s, riskFlags=%d)",
                            event.getUserId(), geoIpInfo.ip(), geoIpInfo.countryCode(), emailSent, riskFlags);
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
        GeoIpInfo geoIpInfo = getCurrentGeoIpInfo();
        if (geoIpInfo == null || geoIpInfo.countryCode() == null || geoIpInfo.countryCode().isBlank()) {
            return false;
        }
        return !loginRecordRepository.hasCountryBeenUsed(userId, geoIpInfo.countryCode());
    }

    @Override
    public boolean isUnknownDevice(int minAgeHours) {
        String userId = getAuthenticatedUserId();
        if (userId == null || deviceCookieDays <= 0) {
            return false;
        }
        byte[] deviceId = DeviceCookieHelper.readDeviceId(session);
        if (deviceId == null) {
            return true;
        }
        if (isSharedDevice(loginRecordRepository, deviceId)) {
            return true;
        }
        Instant cutoff = minAgeHours > 0
                ? Instant.ofEpochMilli(Time.currentTimeMillis()).minus(Duration.ofHours(minAgeHours))
                : null;
        return !loginRecordRepository.hasCleanDeviceHistoryBefore(userId, deviceId, cutoff);
    }

    private boolean isSharedDevice(LoginRecordRepository repo, byte[] deviceId) {
        if (repo == null || deviceId == null || deviceId.length != DeviceCookieHelper.DEVICE_ID_BYTES) {
            return false;
        }
        if (sharedDeviceUserThreshold <= 0) {
            return false;
        }
        int threshold = Math.max(2, sharedDeviceUserThreshold);
        return repo.countDistinctUsersForDevice(deviceId, threshold) >= threshold;
    }

    @Override
    public boolean isImpossibleTravel(
            int windowMinutes,
            boolean triggerOnVpn,
            boolean triggerOnHosting,
            boolean triggerOnRelay
    ) {
        String userId = getAuthenticatedUserId();
        if (userId == null) {
            return false;
        }
        GeoIpInfo geoIpInfo = getCurrentGeoIpInfo();
        if (geoIpInfo == null) {
            return false;
        }
        NetworkClassification classification = networkIntelProvider != null
                ? networkIntelProvider.classify(geoIpInfo)
                : NetworkClassification.NONE;

        if (classification.trustedVpn()) {
            return false;
        }
        if (classification.relay()) {
            return triggerOnRelay;
        }
        if (triggerOnVpn && classification.vpn()) {
            return true;
        }
        if (triggerOnHosting && classification.hosting()) {
            return true;
        }

        ImpossibleTravelPolicy basePolicy = networkIntelProvider != null
                ? networkIntelProvider.getImpossibleTravelPolicy()
                : ImpossibleTravelPolicy.DEFAULT;
        ImpossibleTravelPolicy policy = (windowMinutes > 0
                ? basePolicy.withMaxLookbackMinutes(windowMinutes)
                : basePolicy).withSuppressOnVpn(true);

        DeviceRepresentationProvider deviceProvider = session.getProvider(DeviceRepresentationProvider.class);
        DeviceRepresentation device = deviceProvider != null ? deviceProvider.deviceRepresentation() : null;
        String rawUserAgent = RequestUserAgentHelper.extract(session);
        byte[] incomingDeviceId = deviceCookieDays > 0 ? DeviceCookieHelper.readDeviceId(session) : null;
        boolean sharedDevice = isSharedDevice(loginRecordRepository, incomingDeviceId);
        DeviceFingerprint currentDevice = DeviceFingerprint.from(rawUserAgent, device, incomingDeviceId, sharedDevice);

        Instant now = Instant.ofEpochMilli(Time.currentTimeMillis());
        List<LoginRecordEntity> recent = loginRecordRepository.findRecentLogins(
                userId, now.minus(Duration.ofMinutes(Math.max(1, policy.maxLookbackMinutes()))), RECENT_LOGINS_LOOKBACK_LIMIT);
        ImpossibleTravelDetector.DetectionResult result = ImpossibleTravelDetector.evaluate(
                geoIpInfo,
                now,
                classification,
                currentDevice,
                recent,
                networkIntelProvider,
                policy,
                country -> policy.familiarCountryMinAgeHours() > 0 && loginRecordRepository.hasCleanCountryHistoryBefore(
                        userId,
                        country,
                        now.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                ),
                (asn, country) -> policy.familiarCountryMinAgeHours() > 0 && loginRecordRepository.hasCleanAsnHistoryBefore(
                        userId,
                        asn,
                        country,
                        now.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                ),
                () -> currentDevice.hasPersonalDeviceId()
                        && policy.familiarCountryMinAgeHours() > 0
                        && loginRecordRepository.hasCleanDeviceHistoryBefore(
                                userId,
                                incomingDeviceId,
                                now.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                        )
        );
        return result.impossibleTravel();
    }

    @Override
    public GeoIpInfo getCurrentGeoIpInfo() {
        if (session.getContext() == null || session.getContext().getConnection() == null) {
            return null;
        }
        String ip = session.getContext().getConnection().getRemoteAddr();
        return geoIpProvider.getIpInfo(ip);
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
