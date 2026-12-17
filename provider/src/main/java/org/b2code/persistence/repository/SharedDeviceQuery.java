package org.b2code.persistence.repository;

import org.b2code.loginhistory.SharedDevicePolicy;

import java.util.Locale;

public record SharedDeviceQuery(
        String realmId,
        int minUsers,
        Scope scope,
        Sort sort,
        byte[] deviceId,
        String search,
        SharedDevicePolicy policy,
        SharedDevicePolicy.ResolvedIgnoredFederations ignoredFederations,
        int first,
        int max
) {

    public enum Scope {
        ALL,
        CAMPUS,
        EXTERNAL;

        public static Scope parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return ALL;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT).replace('-', '_')) {
                case "campus", "on_campus", "trusted", "internal" -> CAMPUS;
                case "external", "off_campus", "untrusted" -> EXTERNAL;
                default -> ALL;
            };
        }
    }

    public enum Sort {
        USERS,
        LAST_SEEN,
        LOGINS;

        public static Sort parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return USERS;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT).replace('-', '_')) {
                case "last_seen", "lastseen", "recent", "time" -> LAST_SEEN;
                case "logins", "login_count", "count" -> LOGINS;
                default -> USERS;
            };
        }
    }
}
