package org.b2code.risk;

/**
 * Tuning parameters for physics- and context-aware impossible travel detection.
 */
public record ImpossibleTravelPolicy(
        int maxLookbackMinutes,
        double maxSpeedKmh,
        double minDistanceKm,
        int familiarCountryMinAgeHours,
        double familiarDiffDeviceMinDistanceKm,
        double sameDeviceMinDistanceKm,
        boolean suppressOnVpn
) {

    public static final int DEFAULT_MAX_LOOKBACK_HOURS = 24;
    public static final int DEFAULT_MAX_LOOKBACK_MINUTES = DEFAULT_MAX_LOOKBACK_HOURS * 60;
    public static final double DEFAULT_MAX_SPEED_KMH = 900.0;
    public static final double DEFAULT_MIN_DISTANCE_KM = 500.0;
    public static final int DEFAULT_FAMILIAR_COUNTRY_MIN_AGE_HOURS = 24;
    public static final double DEFAULT_FAMILIAR_DIFF_DEVICE_MIN_DISTANCE_KM = 3000.0;
    public static final double DEFAULT_SAME_DEVICE_MIN_DISTANCE_KM = 1500.0;

    public static final ImpossibleTravelPolicy DEFAULT = new ImpossibleTravelPolicy(
            DEFAULT_MAX_LOOKBACK_MINUTES,
            DEFAULT_MAX_SPEED_KMH,
            DEFAULT_MIN_DISTANCE_KM,
            DEFAULT_FAMILIAR_COUNTRY_MIN_AGE_HOURS,
            DEFAULT_FAMILIAR_DIFF_DEVICE_MIN_DISTANCE_KM,
            DEFAULT_SAME_DEVICE_MIN_DISTANCE_KM,
            true
    );

    public ImpossibleTravelPolicy withMaxLookbackMinutes(int overrideMinutes) {
        int effective = overrideMinutes > 0 ? overrideMinutes : this.maxLookbackMinutes;
        return new ImpossibleTravelPolicy(
                effective,
                this.maxSpeedKmh,
                this.minDistanceKm,
                this.familiarCountryMinAgeHours,
                this.familiarDiffDeviceMinDistanceKm,
                this.sameDeviceMinDistanceKm,
                this.suppressOnVpn
        );
    }

    public ImpossibleTravelPolicy withSuppressOnVpn(boolean suppress) {
        return new ImpossibleTravelPolicy(
                this.maxLookbackMinutes,
                this.maxSpeedKmh,
                this.minDistanceKm,
                this.familiarCountryMinAgeHours,
                this.familiarDiffDeviceMinDistanceKm,
                this.sameDeviceMinDistanceKm,
                suppress
        );
    }
}
