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

    public static final int ALL_KNOWN_MASK = IMPOSSIBLE_TRAVEL | VPN | HOSTING | RELAY;

    private RiskFlags() {
    }

    public static boolean hasFlag(int flags, int bit) {
        return (flags & bit) != 0;
    }

    public static List<String> toNames(int flags) {
        if (flags == NONE) {
            return List.of();
        }
        List<String> names = new ArrayList<>(4);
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
            case "ANY" -> ALL_KNOWN_MASK;
            case "IMPOSSIBLE_TRAVEL" -> IMPOSSIBLE_TRAVEL;
            case "VPN" -> VPN;
            case "HOSTING" -> HOSTING;
            case "RELAY" -> RELAY;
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
}
