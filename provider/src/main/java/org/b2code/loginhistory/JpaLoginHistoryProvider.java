package org.b2code.loginhistory;

import jakarta.persistence.EntityExistsException;
import jakarta.persistence.PessimisticLockException;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.b2code.persistence.repository.SharedDeviceEvaluation;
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
import java.util.concurrent.atomic.AtomicReference;

@JBossLog
public class JpaLoginHistoryProvider implements LoginHistoryProvider {

    static final int MAX_RECORD_ATTEMPTS = 3;
    static final int RECENT_LOGINS_LOOKBACK_LIMIT = 50;

    private final KeycloakSession session;
    private final GeoIpProvider geoIpProvider;
    private final LoginRecordRepository loginRecordRepository;
    private final NetworkIntelProvider networkIntelProvider;
    private final int retentionHours;
    private final int deviceCookieDays;
    private final SharedDevicePolicy sharedDevicePolicy;

    public JpaLoginHistoryProvider(KeycloakSession session) {
        this(session, 24 * 30, DeviceCookieHelper.DEFAULT_COOKIE_DAYS, SharedDevicePolicy.DEFAULT);
    }

    public JpaLoginHistoryProvider(KeycloakSession session, int deviceCookieDays, int sharedDeviceUserThreshold) {
        this(session, 24 * 30, deviceCookieDays, new SharedDevicePolicy(sharedDeviceUserThreshold, null, java.util.Set.of(), null));
    }

    public JpaLoginHistoryProvider(KeycloakSession session, int deviceCookieDays, SharedDevicePolicy sharedDevicePolicy) {
        this(session, 24 * 30, deviceCookieDays, sharedDevicePolicy);
    }

    public JpaLoginHistoryProvider(
            KeycloakSession session,
            int retentionHours,
            int deviceCookieDays,
            SharedDevicePolicy sharedDevicePolicy
    ) {
        this.session = session;
        this.geoIpProvider = session.getProvider(GeoIpProvider.class);
        this.loginRecordRepository = session.getProvider(LoginRecordRepository.class);
        this.networkIntelProvider = session.getProvider(NetworkIntelProvider.class);
        this.retentionHours = retentionHours;
        this.deviceCookieDays = deviceCookieDays;
        this.sharedDevicePolicy = sharedDevicePolicy != null ? sharedDevicePolicy : SharedDevicePolicy.DEFAULT;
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
            byte[] effectiveDeviceId,
            List<PreMfaAttemptRecorder.Marker> preMfaMarkersToReplace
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
        List<PreMfaAttemptRecorder.Marker> markersToReplace =
                preMfaMarkersToReplace != null ? preMfaMarkersToReplace : List.of();

        RealmModel outerRealm = session.getContext() != null ? session.getContext().getRealm() : null;
        SharedDevicePolicy.ResolvedIgnoredFederations preResolvedIgnored =
                sharedDevicePolicy.resolveIgnoredFederations(outerRealm);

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

                    SharedDevicePolicy.ResolvedIgnoredFederations resolvedIgnored = preResolvedIgnored;
                    if (outerRealm == null && sharedDevicePolicy.hasIgnoredFederations()
                            && event.getRealmId() != null && txSession.realms() != null) {
                        RealmModel txRealm = txSession.realms().getRealm(event.getRealmId());
                        resolvedIgnored = sharedDevicePolicy.resolveIgnoredFederations(txRealm);
                    }

                    int threshold = sharedDevicePolicy.effectiveThreshold();
                    SharedDeviceEvaluation sharedEval = evaluateSharedDevice(
                            txRepo, normalizedIncomingId, event.getUserId(), resolvedIgnored, threshold);
                    boolean sharedDevice = sharedEval.isShared(threshold);
                    if (sharedDevice) {
                        riskFlags |= RiskFlags.SHARED_DEVICE;
                    }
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

                    if (sharedEval.crossedThreshold(threshold) && normalizedIncomingId != null) {
                        int taggedEarlier = txRepo.markDeviceRowsShared(normalizedIncomingId);
                        if (taggedEarlier > 0) {
                            log.debugf("Browser crossed shared-device threshold (%d): tagged %d earlier row(s)",
                                    threshold, taggedEarlier);
                        }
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

                    for (PreMfaAttemptRecorder.Marker marker : markersToReplace) {
                        if (marker != null) {
                            txRepo.deletePreMfaAttempt(event.getUserId(), marker.timestamp(), marker.ipAddress());
                        }
                    }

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

    @Override
    public boolean hasRecentAlertEmail(
            String userId,
            String ipAddress,
            byte[] deviceId,
            String countryCode,
            int cooldownMinutes
    ) {
        if (userId == null || userId.isBlank() || cooldownMinutes <= 0 || loginRecordRepository == null) {
            return false;
        }
        Instant since = Instant.ofEpochMilli(Time.currentTimeMillis()).minus(Duration.ofMinutes(cooldownMinutes));
        return loginRecordRepository.hasRecentAlertEmail(userId, ipAddress, deviceId, countryCode, since);
    }

    @Override
    public Long recordPreMfaAttempt(
            String userId,
            Instant timestamp,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            byte[] incomingDeviceId,
            boolean emailSent
    ) {
        if (userId == null || userId.isBlank() || geoIpInfo == null) {
            return null;
        }
        Instant effectiveTime = timestamp != null
                ? Instant.ofEpochSecond(timestamp.getEpochSecond())
                : Instant.ofEpochSecond(Time.currentTimeMillis() / 1000L);
        NetworkClassification classification = networkIntelProvider != null
                ? networkIntelProvider.classify(geoIpInfo)
                : NetworkClassification.NONE;
        int baseRiskFlags = classification.toRiskFlags() | RiskFlags.PRE_MFA_ATTEMPT;
        ImpossibleTravelPolicy basePolicy = networkIntelProvider != null
                ? networkIntelProvider.getImpossibleTravelPolicy()
                : ImpossibleTravelPolicy.DEFAULT;
        byte[] normalizedIncomingId = (incomingDeviceId != null && incomingDeviceId.length == DeviceCookieHelper.DEVICE_ID_BYTES)
                ? incomingDeviceId
                : null;

        AtomicReference<Long> persistedId = new AtomicReference<>();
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

                    DeviceFingerprint currentDevice = DeviceFingerprint.from(
                            rawUserAgent, device, normalizedIncomingId, false);
                    Instant lookbackStart = effectiveTime.minus(Duration.ofMinutes(Math.max(1, policy.maxLookbackMinutes())));
                    List<LoginRecordEntity> recent = txRepo.findRecentLogins(
                            userId, lookbackStart, RECENT_LOGINS_LOOKBACK_LIMIT);
                    ImpossibleTravelDetector.DetectionResult travel = ImpossibleTravelDetector.evaluate(
                            geoIpInfo,
                            effectiveTime,
                            classification,
                            currentDevice,
                            recent,
                            effectiveIntel,
                            policy.withSuppressOnVpn(true),
                            country -> policy.familiarCountryMinAgeHours() > 0 && txRepo.hasCleanCountryHistoryBefore(
                                    userId,
                                    country,
                                    effectiveTime.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                            ),
                            (asn, country) -> policy.familiarCountryMinAgeHours() > 0 && txRepo.hasCleanAsnHistoryBefore(
                                    userId,
                                    asn,
                                    country,
                                    effectiveTime.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                            ),
                            () -> currentDevice.hasPersonalDeviceId()
                                    && policy.familiarCountryMinAgeHours() > 0
                                    && txRepo.hasCleanDeviceHistoryBefore(
                                            userId,
                                            normalizedIncomingId,
                                            effectiveTime.minus(Duration.ofHours(policy.familiarCountryMinAgeHours()))
                                    )
                    );
                    if (travel.impossibleTravel()) {
                        riskFlags |= RiskFlags.IMPOSSIBLE_TRAVEL;
                    }

                    LoginRecordEntity saved = txRepo.recordLogin(
                            userId,
                            effectiveTime,
                            geoIpInfo,
                            device,
                            rawUserAgent,
                            emailSent,
                            riskFlags,
                            normalizedIncomingId);
                    if (saved != null) {
                        persistedId.set(saved.getId());
                    }
                    log.debugf("Recorded pre-MFA attempt for user %s from %s (%s, emailSent=%s, riskFlags=%d, id=%s)",
                            userId, geoIpInfo.ip(), geoIpInfo.countryCode(), emailSent, riskFlags, persistedId.get());
                });
                return persistedId.get();
            } catch (RuntimeException e) {
                if (attempt < MAX_RECORD_ATTEMPTS && isRetryableConcurrencyError(e)) {
                    log.debugf("Concurrent lookup insert while recording pre-MFA attempt for user %s (attempt %d/%d), retrying",
                            userId, attempt, MAX_RECORD_ATTEMPTS);
                    continue;
                }
                throw e;
            }
        }
        return null;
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
    public boolean isUnknownLocation(int lookbackDays) {
        String userId = getAuthenticatedUserId();
        if (userId == null) {
            return false;
        }
        GeoIpInfo geoIpInfo = getCurrentGeoIpInfo();
        if (geoIpInfo == null || geoIpInfo.countryCode() == null || geoIpInfo.countryCode().isBlank()) {
            return false;
        }
        if (lookbackDays > 0) {
            Instant since = Instant.ofEpochMilli(Time.currentTimeMillis()).minus(Duration.ofDays(lookbackDays));
            return !loginRecordRepository.hasCountryBeenUsedSince(userId, geoIpInfo.countryCode(), since);
        }
        return !loginRecordRepository.hasCountryBeenUsed(userId, geoIpInfo.countryCode());
    }

    @Override
    public int getRetentionHours() {
        return retentionHours;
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
        if (isSharedDevice(loginRecordRepository, deviceId, userId)) {
            return true;
        }
        Instant cutoff = minAgeHours > 0
                ? Instant.ofEpochMilli(Time.currentTimeMillis()).minus(Duration.ofHours(minAgeHours))
                : null;
        return !loginRecordRepository.hasCleanDeviceHistoryBefore(userId, deviceId, cutoff);
    }

    @Override
    public SharedDevicePolicy getSharedDevicePolicy() {
        return sharedDevicePolicy;
    }

    private boolean isSharedDevice(LoginRecordRepository repo, byte[] deviceId, String currentUserId) {
        int threshold = sharedDevicePolicy.effectiveThreshold();
        if (threshold <= 0) {
            return false;
        }
        RealmModel realm = session.getContext() != null ? session.getContext().getRealm() : null;
        SharedDevicePolicy.ResolvedIgnoredFederations resolvedIgnored =
                sharedDevicePolicy.resolveIgnoredFederations(realm);
        return evaluateSharedDevice(repo, deviceId, currentUserId, resolvedIgnored, threshold).isShared(threshold);
    }

    private SharedDeviceEvaluation evaluateSharedDevice(
            LoginRecordRepository repo,
            byte[] deviceId,
            String currentUserId,
            SharedDevicePolicy.ResolvedIgnoredFederations resolvedIgnored,
            int threshold
    ) {
        if (repo == null || deviceId == null || deviceId.length != DeviceCookieHelper.DEVICE_ID_BYTES || threshold <= 0) {
            return SharedDeviceEvaluation.NONE;
        }
        return repo.evaluateSharedDeviceForLogin(
                deviceId,
                currentUserId,
                sharedDevicePolicy,
                resolvedIgnored,
                threshold);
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

        return evaluateImpossibleTravel(windowMinutes).impossibleTravel();
    }

    @Override
    public ImpossibleTravelDetector.DetectionResult evaluateImpossibleTravel(int windowMinutes) {
        String userId = getAuthenticatedUserId();
        if (userId == null) {
            return ImpossibleTravelDetector.DetectionResult.NONE;
        }
        GeoIpInfo geoIpInfo = getCurrentGeoIpInfo();
        if (geoIpInfo == null) {
            return ImpossibleTravelDetector.DetectionResult.NONE;
        }
        NetworkClassification classification = networkIntelProvider != null
                ? networkIntelProvider.classify(geoIpInfo)
                : NetworkClassification.NONE;

        if (classification.trustedVpn() || classification.relay()) {
            return ImpossibleTravelDetector.DetectionResult.NONE;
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
        boolean sharedDevice = isSharedDevice(loginRecordRepository, incomingDeviceId, userId);
        DeviceFingerprint currentDevice = DeviceFingerprint.from(rawUserAgent, device, incomingDeviceId, sharedDevice);

        Instant now = Instant.ofEpochMilli(Time.currentTimeMillis());
        List<LoginRecordEntity> recent = loginRecordRepository.findRecentLogins(
                userId, now.minus(Duration.ofMinutes(Math.max(1, policy.maxLookbackMinutes()))), RECENT_LOGINS_LOOKBACK_LIMIT);
        return ImpossibleTravelDetector.evaluate(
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
