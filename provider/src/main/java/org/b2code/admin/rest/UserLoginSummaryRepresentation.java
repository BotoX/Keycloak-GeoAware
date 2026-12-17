package org.b2code.admin.rest;

import org.b2code.persistence.repository.UserLoginSummary;

import java.util.List;

public record UserLoginSummaryRepresentation(
        long totalLogins,
        long emailSentCount,
        long impossibleTravelCount,
        long vpnCount,
        long hostingCount,
        long relayCount,
        long sharedDeviceCount,
        long preMfaAttemptCount,
        List<String> countries
) {
    public static UserLoginSummaryRepresentation from(UserLoginSummary summary) {
        if (summary == null) {
            return new UserLoginSummaryRepresentation(0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L, List.of());
        }
        return new UserLoginSummaryRepresentation(
                summary.totalLogins(),
                summary.emailSentCount(),
                summary.impossibleTravelCount(),
                summary.vpnCount(),
                summary.hostingCount(),
                summary.relayCount(),
                summary.sharedDeviceCount(),
                summary.preMfaAttemptCount(),
                summary.countries() != null ? summary.countries() : List.of()
        );
    }
}
