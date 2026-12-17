package org.b2code.loginhistory;

import com.google.auto.service.AutoService;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.ServerInfoAwareFactory;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.b2code.risk.NetworkIntelProvider;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.Provider;
import org.keycloak.services.scheduled.ClusterAwareScheduledTaskRunner;
import org.keycloak.timer.TimerProvider;

import java.time.Duration;
import java.util.Set;

@JBossLog
@AutoService(LoginHistoryProviderFactory.class)
public class JpaLoginHistoryProviderFactory extends ServerInfoAwareFactory implements LoginHistoryProviderFactory {

    public static final String PROVIDER_ID = "jpa";

    private static final String RETENTION_HOURS_PARAM = "retentionHours";
    private static final int RETENTION_HOURS_DEFAULT = 24 * 30; // 30 days

    private static final String CLEANUP_INTERVAL_MINUTES_PARAM = "cleanupIntervalMinutes";
    private static final int CLEANUP_INTERVAL_MINUTES_DEFAULT = 5;

    private static final String DEVICE_COOKIE_DAYS_PARAM = "deviceCookieDays";
    private static final String SHARED_DEVICE_USER_THRESHOLD_PARAM = "sharedDeviceUserThreshold";

    private Config.Scope config;
    private int deviceCookieDays = DeviceCookieHelper.DEFAULT_COOKIE_DAYS;
    private int sharedDeviceUserThreshold = DeviceCookieHelper.DEFAULT_SHARED_DEVICE_USER_THRESHOLD;

    @Override
    public LoginHistoryProvider create(KeycloakSession session) {
        return new JpaLoginHistoryProvider(session, deviceCookieDays, sharedDeviceUserThreshold);
    }

    @Override
    public void init(Config.Scope scope) {
        this.config = scope;
        if (scope != null) {
            this.deviceCookieDays = scope.getInt(DEVICE_COOKIE_DAYS_PARAM, DeviceCookieHelper.DEFAULT_COOKIE_DAYS);
            this.sharedDeviceUserThreshold = scope.getInt(
                    SHARED_DEVICE_USER_THRESHOLD_PARAM,
                    DeviceCookieHelper.DEFAULT_SHARED_DEVICE_USER_THRESHOLD);
        }
    }

    @Override
    public void postInit(KeycloakSessionFactory sessionFactory) {
        initCleanupTimer(sessionFactory);
    }

    private void initCleanupTimer(KeycloakSessionFactory sessionFactory) {
        int retentionHours = config != null
                ? config.getInt(RETENTION_HOURS_PARAM, RETENTION_HOURS_DEFAULT)
                : RETENTION_HOURS_DEFAULT;
        if (retentionHours <= 0) {
            log.infof("Login history retentionHours=%d; cleanup timer disabled.", retentionHours);
            return;
        }

        int cleanupIntervalMinutes = config != null
                ? config.getInt(CLEANUP_INTERVAL_MINUTES_PARAM, CLEANUP_INTERVAL_MINUTES_DEFAULT)
                : CLEANUP_INTERVAL_MINUTES_DEFAULT;
        if (cleanupIntervalMinutes <= 0) {
            log.infof("Login history cleanupIntervalMinutes=%d; cleanup timer disabled.", cleanupIntervalMinutes);
            return;
        }

        long intervalMillis = Duration.ofMinutes(cleanupIntervalMinutes).toMillis();
        try (KeycloakSession session = sessionFactory.create()) {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            log.infof("Scheduling GeoAware cleanup task: retentionHours=%d, cleanupIntervalMinutes=%d",
                    retentionHours, cleanupIntervalMinutes);
            LoginHistoryCleanupTask cleanupTask = new LoginHistoryCleanupTask(retentionHours);
            ClusterAwareScheduledTaskRunner runner = new ClusterAwareScheduledTaskRunner(sessionFactory, cleanupTask, intervalMillis);
            timer.schedule(runner, intervalMillis);
        }
    }

    @Override
    public Set<Class<? extends Provider>> dependsOn() {
        return Set.of(LoginRecordRepository.class, NetworkIntelProvider.class);
    }

    @Override
    public void close() {
        // NOOP
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
