package org.b2code.loginhistory;

import lombok.RequiredArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.PluginConstants;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.keycloak.models.KeycloakSession;
import org.keycloak.timer.ScheduledTask;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

@JBossLog
@RequiredArgsConstructor
public class LoginHistoryCleanupTask implements ScheduledTask {

    private static final long ORPHAN_PRUNE_INTERVAL_MILLIS = Duration.ofHours(24).toMillis();

    private final int retentionHours;
    private final AtomicLong lastOrphanPruneMillis = new AtomicLong(0L);

    @Override
    public void run(KeycloakSession session) {
        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        long now = System.currentTimeMillis();
        long prev = lastOrphanPruneMillis.get();
        boolean pruneOrphans = (now - prev >= ORPHAN_PRUNE_INTERVAL_MILLIS)
                && lastOrphanPruneMillis.compareAndSet(prev, now);

        long deleted = repository.cleanupOldRecords(retentionHours, pruneOrphans);
        if (deleted > 0) {
            log.debugf("Removed %d expired login record(s) older than %d hours (pruneOrphans=%s)",
                    Long.valueOf(deleted), Integer.valueOf(retentionHours), Boolean.valueOf(pruneOrphans));
        }
    }

    @Override
    public String getTaskName() {
        return PluginConstants.PLUGIN_NAME + "_" + getClass().getSimpleName();
    }
}
