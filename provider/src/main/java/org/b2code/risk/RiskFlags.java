package org.b2code.risk;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Compact bitmask stored in {@code geoaware_login.RISK_FLAGS} (SMALLINT UNSIGNED).
 */
public final class RiskFlags {

    public static final int NONE = 0;
    public static final int IMPOSSIBLE_TRAVEL = 1;
    public static final int VPN = 1 << 1;
    public static final int HOSTING = 1 << 2;
    public static final int RELAY = 1 << 3;
    public static final int SHARED_DEVICE = 1 << 4;
    public static final int PRE_MFA_ATTEMPT = 1 << 5;

    /**
     * Bitmask of network/travel security risk flags matched by the {@code "ANY"} filter.
     * Intentionally excludes {@link #SHARED_DEVICE} and {@link #PRE_MFA_ATTEMPT}, which have
     * their own dedicated filters.
     */
    public static final int ANY_RISK_MASK = IMPOSSIBLE_TRAVEL | VPN | HOSTING | RELAY;

    /**
     * Bitmask of all stored bits in {@code geoaware_login.RISK_FLAGS}.
     */
    public static final int ALL_KNOWN_MASK = ANY_RISK_MASK | SHARED_DEVICE | PRE_MFA_ATTEMPT;

    /**
     * {@code RISK_FLAGS} values considered "clean" for familiar country/ASN history checks
     * (no network or travel risk flags, and not a pre-MFA incomplete attempt; a shared campus
     * browser without other flags still counts).
     */
    public static final List<Integer> CLEAN_NETWORK_VALUES = List.of(NONE, SHARED_DEVICE);

    /**
     * {@code RISK_FLAGS} values representing completed logins (everything without {@link #PRE_MFA_ATTEMPT}).
     */
    public static final List<Integer> COMPLETED_LOGIN_VALUES = List.copyOf(valuesWithoutBit(PRE_MFA_ATTEMPT));

    private RiskFlags() {
    }

    public static boolean hasFlag(int flags, int bit) {
        return (flags & bit) != 0;
    }

    public static List<String> toNames(int flags) {
        if (flags == NONE) {
            return List.of();
        }
        List<String> names = new ArrayList<>(6);
        if (hasFlag(flags, IMPOSSIBLE_TRAVEL)) {
            names.add("IMPOSSIBLE_TRAVEL");
        }
        if (hasFlag(flags, VPN)) {
            names.add("VPN");
        }
        if (hasFlag(flags, HOSTING)) {
            names.add("HOSTING");
        }
        if (hasFlag(flags, RELAY)) {
            names.add("RELAY");
        }
        if (hasFlag(flags, SHARED_DEVICE)) {
            names.add("SHARED_DEVICE");
        }
        if (hasFlag(flags, PRE_MFA_ATTEMPT)) {
            names.add("PRE_MFA_ATTEMPT");
        }
        return names;
    }

    public static String toCsvString(int flags) {
        List<String> names = toNames(flags);
        return names.isEmpty() ? "" : String.join(";", names);
    }

    /**
     * Parses a flag filter name into a bitmask. Returns {@link #ALL_KNOWN_MASK} for {@code "ANY"},
     * a single flag bit for known flag names, or {@code null} if unknown/blank.
     */
    public static Integer parseFilterMask(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        return switch (raw.trim().toUpperCase(Locale.ROOT).replace('-', '_')) {
            case "ANY" -> ANY_RISK_MASK;
            case "IMPOSSIBLE_TRAVEL" -> IMPOSSIBLE_TRAVEL;
            case "VPN" -> VPN;
            case "HOSTING" -> HOSTING;
            case "RELAY" -> RELAY;
            case "SHARED_DEVICE", "SHARED" -> SHARED_DEVICE;
            case "PRE_MFA_ATTEMPT", "PRE_MFA" -> PRE_MFA_ATTEMPT;
            default -> null;
        };
    }

    /**
     * Computes all bitmask values in {@code 0..ALL_KNOWN_MASK} that have at least one bit in {@code mask} set.
     * Used for dialect-portable, index-friendly JPQL {@code IN} queries across MariaDB and H2.
     */
    public static List<Integer> matchingValuesForAnyBit(int mask) {
        int effective = mask & ALL_KNOWN_MASK;
        if (effective == 0) {
            return List.of();
        }
        List<Integer> values = new ArrayList<>(ALL_KNOWN_MASK);
        for (int candidate = 1; candidate <= ALL_KNOWN_MASK; candidate++) {
            if ((candidate & effective) != 0) {
                values.add(candidate);
            }
        }
        return values;
    }

    /**
     * Computes all bitmask values in {@code 0..ALL_KNOWN_MASK} that do NOT have {@code bit} set.
     */
    public static List<Integer> valuesWithoutBit(int bit) {
        int effective = bit & ALL_KNOWN_MASK;
        List<Integer> values = new ArrayList<>(ALL_KNOWN_MASK);
        for (int candidate = 0; candidate <= ALL_KNOWN_MASK; candidate++) {
            if ((candidate & effective) == 0) {
                values.add(candidate);
            }
        }
        return values;
    }
}
