package org.b2code.persistence.repository;

import java.util.List;

public record UserLoginSummary(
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
    public UserLoginSummary(
            long totalLogins,
            long emailSentCount,
            long impossibleTravelCount,
            long vpnCount,
            long hostingCount,
            long relayCount,
            List<String> countries
    ) {
        this(totalLogins, emailSentCount, impossibleTravelCount, vpnCount, hostingCount, relayCount, 0L, 0L, countries);
    }

    public UserLoginSummary(
            long totalLogins,
            long emailSentCount,
            long impossibleTravelCount,
            long vpnCount,
            long hostingCount,
            long relayCount,
            long sharedDeviceCount,
            List<String> countries
    ) {
        this(totalLogins, emailSentCount, impossibleTravelCount, vpnCount, hostingCount, relayCount, sharedDeviceCount, 0L, countries);
    }
}
