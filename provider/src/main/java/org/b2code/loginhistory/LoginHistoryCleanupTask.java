package org.b2code.loginhistory;

import lombok.RequiredArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.PluginConstants;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.keycloak.models.KeycloakSession;
import org.keycloak.timer.ScheduledTask;

@JBossLog
@RequiredArgsConstructor
public class LoginHistoryCleanupTask implements ScheduledTask {

    private final int retentionHours;

    @Override
    public void run(KeycloakSession session) {
        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        long deleted = repository.cleanupOldRecords(retentionHours);
        if (deleted > 0) {
            log.debugf("Removed %d expired login record(s) older than %d hours", deleted, retentionHours);
        }
    }

    @Override
    public String getTaskName() {
        return PluginConstants.PLUGIN_NAME + "_" + getClass().getSimpleName();
    }
}
