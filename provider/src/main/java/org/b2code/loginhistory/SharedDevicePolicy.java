package org.b2code.loginhistory;

import org.b2code.persistence.repository.LoginRecordFilter;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.RealmModel;
import org.keycloak.storage.UserStorageProvider;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Policy governing how browsers ({@code GEOAWARE_DEVICE}) are classified as shared devices.
 *
 * <p>Supports:
 * <ul>
 *   <li>{@code userThreshold}: minimum distinct people required to classify a browser as shared (default {@code 2}; {@code <= 0} disables).</li>
 *   <li>{@code personAttribute}: optional Keycloak user attribute (e.g. {@code UGOPersonId}) that groups multiple
 *       accounts belonging to the same human (e.g. student + employee) into a single person.</li>
 *   <li>{@code ignoredFederations}: optional federation IDs, federation display names, or {@code local} whose accounts
 *       (e.g. shared mailboxes, room accounts, service accounts) are excluded from shared-device counting.</li>
 *   <li>{@code ignoredAttribute}: optional user attribute name; users with value {@code true}/{@code 1}/{@code yes}
 *       are excluded from shared-device counting.</li>
 * </ul>
 */
public record SharedDevicePolicy(
        int userThreshold,
        String personAttribute,
        Set<String> ignoredFederations,
        String ignoredAttribute
) {

    public static final SharedDevicePolicy DEFAULT = new SharedDevicePolicy(
            DeviceCookieHelper.DEFAULT_SHARED_DEVICE_USER_THRESHOLD,
            null,
            Set.of(),
            null
    );

    public SharedDevicePolicy {
        personAttribute = normalizeBlank(personAttribute);
        ignoredAttribute = normalizeBlank(ignoredAttribute);
        if (ignoredFederations == null || ignoredFederations.isEmpty()) {
            ignoredFederations = Set.of();
        } else {
            Set<String> cleaned = new LinkedHashSet<>();
            for (String entry : ignoredFederations) {
                String trimmed = normalizeBlank(entry);
                if (trimmed != null) {
                    cleaned.add(trimmed);
                }
            }
            ignoredFederations = Collections.unmodifiableSet(cleaned);
        }
    }

    public boolean isEnabled() {
        return userThreshold > 0;
    }

    public int effectiveThreshold() {
        return userThreshold <= 0 ? 0 : Math.max(2, userThreshold);
    }

    public boolean hasPersonAttribute() {
        return personAttribute != null;
    }

    public boolean hasIgnoredAttribute() {
        return ignoredAttribute != null;
    }

    public boolean hasIgnoredFederations() {
        return !ignoredFederations.isEmpty();
    }

    public static Set<String> parseCsvTokens(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> tokens = new LinkedHashSet<>();
        for (String part : raw.split("[,;]")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                tokens.add(trimmed);
            }
        }
        return Collections.unmodifiableSet(tokens);
    }

    public static boolean isTruthyAttributeValue(String value) {
        if (value == null) {
            return false;
        }
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        return "true".equals(normalized) || "1".equals(normalized) || "yes".equals(normalized);
    }

    /**
     * Resolves configured {@link #ignoredFederations()} (which may contain component IDs,
     * case-insensitive federation display names, or {@code local}) into concrete federation link IDs
     * for {@code realm}.
     */
    public ResolvedIgnoredFederations resolveIgnoredFederations(RealmModel realm) {
        if (ignoredFederations.isEmpty()) {
            return ResolvedIgnoredFederations.EMPTY;
        }
        boolean ignoreLocal = false;
        Set<String> ids = new LinkedHashSet<>();
        Set<String> lowerTokens = new LinkedHashSet<>();
        for (String token : ignoredFederations) {
            String lower = token.toLowerCase(Locale.ROOT);
            if ("local".equals(lower) || LoginRecordFilter.LOCAL_FEDERATION.equalsIgnoreCase(token)) {
                ignoreLocal = true;
            } else {
                ids.add(token);
                lowerTokens.add(lower);
            }
        }
        if (realm != null && !lowerTokens.isEmpty()) {
            Stream<ComponentModel> providers = realm.getStorageProviders(UserStorageProvider.class);
            if (providers != null) {
                providers.forEach(c -> {
                    if (c == null || c.getId() == null) {
                        return;
                    }
                    if (lowerTokens.contains(c.getId().toLowerCase(Locale.ROOT))
                            || (c.getName() != null && lowerTokens.contains(c.getName().trim().toLowerCase(Locale.ROOT)))) {
                        ids.add(c.getId());
                    }
                });
            }
        }
        return new ResolvedIgnoredFederations(ignoreLocal, Collections.unmodifiableSet(ids));
    }

    public record ResolvedIgnoredFederations(boolean ignoreLocal, Set<String> federationIds) {
        public static final ResolvedIgnoredFederations EMPTY = new ResolvedIgnoredFederations(false, Set.of());

        public boolean isEmpty() {
            return !ignoreLocal && (federationIds == null || federationIds.isEmpty());
        }

        public boolean isIgnored(String federationLink) {
            if (federationLink == null || federationLink.isBlank()) {
                return ignoreLocal;
            }
            return federationIds != null && federationIds.contains(federationLink);
        }
    }

    private static String normalizeBlank(String s) {
        if (s == null) {
            return null;
        }
        String trimmed = s.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
