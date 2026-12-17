package org.b2code.risk;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.LoginRecordEntity;

import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/**
 * Physics- and context-aware impossible travel detector.
 *
 * <p>Combines:
 * <ol>
 *   <li>Minimum border-to-border country distance ({@link CountryGeo}) and commercial-jet
 *       speed limit ({@link ImpossibleTravelPolicy#maxSpeedKmh()}) over a configurable lookback
 *       window (default 24h) instead of a fixed 120-minute cutoff.</li>
 *   <li>Benign network exclusions: trusted campus CIDRs/ASNs, privacy relays (Apple Private Relay,
 *       Cloudflare WARP), commercial VPNs (tagged {@link RiskFlags#VPN} separately), and ignored
 *       target countries (e.g. home country {@code AT} for roaming SIMs). Bordering/nearby countries
 *       are handled automatically by the minimum border-to-border distance threshold.</li>
 *   <li>Historical country familiarity: suppresses roaming noise when the user has clean login
 *       history in the destination country older than {@code familiarCountryMinAgeHours}, while
 *       still flagging intercontinental jumps from a different device.</li>
 *   <li>Same-device vs. different-device awareness: relaxes regional hops on the exact same
 *       browser/User-Agent while keeping full sensitivity when the device changes.</li>
 * </ol>
 */
public final class ImpossibleTravelDetector {

    private static final long UNKNOWN_COUNTRY_FALLBACK_WINDOW_SECONDS = 120L * 60L;

    public record DetectionResult(
            boolean impossibleTravel,
            String previousCountryCode,
            long deltaSeconds,
            double minDistanceKm,
            double impliedSpeedKmh,
            boolean sameDevice,
            boolean familiarCountry
    ) {
        public static final DetectionResult NONE =
                new DetectionResult(false, null, -1L, 0.0, 0.0, false, false);
    }

    private ImpossibleTravelDetector() {
    }

    public static DetectionResult evaluate(
            GeoIpInfo currentGeo,
            Instant currentTime,
            NetworkClassification currentClassification,
            DeviceFingerprint currentDevice,
            List<LoginRecordEntity> recentLogins,
            NetworkIntelProvider networkIntel,
            ImpossibleTravelPolicy policy,
            Predicate<String> familiarCountryLookup
    ) {
        return evaluate(
                currentGeo,
                currentTime,
                currentClassification,
                currentDevice,
                recentLogins,
                networkIntel,
                policy,
                familiarCountryLookup,
                null
        );
    }

    public static DetectionResult evaluate(
            GeoIpInfo currentGeo,
            Instant currentTime,
            NetworkClassification currentClassification,
            DeviceFingerprint currentDevice,
            List<LoginRecordEntity> recentLogins,
            NetworkIntelProvider networkIntel,
            ImpossibleTravelPolicy policy,
            Predicate<String> familiarCountryLookup,
            BiPredicate<Long, String> familiarAsnLookup
    ) {
        return evaluate(
                currentGeo,
                currentTime,
                currentClassification,
                currentDevice,
                recentLogins,
                networkIntel,
                policy,
                familiarCountryLookup,
                familiarAsnLookup,
                null
        );
    }

    public static DetectionResult evaluate(
            GeoIpInfo currentGeo,
            Instant currentTime,
            NetworkClassification currentClassification,
            DeviceFingerprint currentDevice,
            List<LoginRecordEntity> recentLogins,
            NetworkIntelProvider networkIntel,
            ImpossibleTravelPolicy policy,
            Predicate<String> familiarCountryLookup,
            BiPredicate<Long, String> familiarAsnLookup,
            BooleanSupplier familiarDeviceLookup
    ) {
        if (currentGeo == null || currentTime == null || recentLogins == null || recentLogins.isEmpty()) {
            return DetectionResult.NONE;
        }
        String currentCountry = CountryGeo.normalize(currentGeo.countryCode());
        if (currentCountry == null) {
            return DetectionResult.NONE;
        }

        ImpossibleTravelPolicy effectivePolicy = policy != null ? policy : ImpossibleTravelPolicy.DEFAULT;
        NetworkClassification classification = currentClassification != null
                ? currentClassification
                : NetworkClassification.NONE;
        // Only institutional VPN pools (trustedVpn) and privacy relays are excluded — physical campus
        // networks (trusted && !trustedVpn) remain valid physical location anchors/targets.
        if (classification.trustedVpn() || classification.relay()) {
            return DetectionResult.NONE;
        }
        if (effectivePolicy.suppressOnVpn() && classification.vpn()) {
            return DetectionResult.NONE;
        }
        // Ignored target countries (e.g. home country AT for roaming SIMs) do not suppress hosting/VPS IPs
        if (!classification.hosting()
                && networkIntel != null
                && networkIntel.isIgnoredImpossibleTravelTarget(currentCountry)) {
            return DetectionResult.NONE;
        }

        int lookbackMinutes = Math.max(1, effectivePolicy.maxLookbackMinutes());
        double maxSpeedKmh = Math.max(1.0, effectivePolicy.maxSpeedKmh());
        double minDistanceKm = Math.max(0.0, effectivePolicy.minDistanceKm());
        Instant windowStart = currentTime.minus(Duration.ofMinutes(lookbackMinutes));

        Boolean familiarCache = null;
        Boolean familiarAsnCache = null;
        Boolean familiarDeviceCache = null;
        Long currentAsn = currentGeo.asn();
        Set<String> suppressedFromCountries = null;

        // recentLogins are ordered newest-first
        for (LoginRecordEntity prev : recentLogins) {
            if (prev == null || prev.getTime() == null) {
                continue;
            }
            if (prev.getTime().isAfter(currentTime) || prev.getTime().isBefore(windowStart)) {
                continue;
            }
            String prevCountry = CountryGeo.normalize(prev.getCountryCode());
            if (prevCountry == null) {
                continue;
            }
            if (isExcludedPrevious(prev, networkIntel, effectivePolicy.suppressOnVpn())) {
                continue;
            }

            // Already logged in from the destination country more recently than any earlier anchor
            if (prevCountry.equals(currentCountry)) {
                return DetectionResult.NONE;
            }
            if (suppressedFromCountries != null && suppressedFromCountries.contains(prevCountry)) {
                continue;
            }

            long deltaSeconds = Math.max(0L, Duration.between(prev.getTime(), currentTime).getSeconds());
            double distanceKm = CountryGeo.minDistanceKm(prevCountry, currentCountry);
            double impliedSpeedKmh;

            if (distanceKm < 0.0) {
                // Unknown country geometry fallback: use conservative 120-minute window
                if (deltaSeconds > UNKNOWN_COUNTRY_FALLBACK_WINDOW_SECONDS) {
                    continue;
                }
                impliedSpeedKmh = 0.0;
            } else {
                if (distanceKm < minDistanceKm) {
                    continue;
                }
                double requiredSeconds = (distanceKm / maxSpeedKmh) * 3600.0;
                if (deltaSeconds >= requiredSeconds) {
                    continue;
                }
                impliedSpeedKmh = deltaSeconds > 0L
                        ? distanceKm / (deltaSeconds / 3600.0)
                        : Double.POSITIVE_INFINITY;
            }

            // Context-aware suppression (#2a historical familiarity + #2b device match).
            // Never suppress hosting/VPS/datacenter jumps using familiarity or device/User-Agent matching.
            boolean sameDevice = currentDevice != null && currentDevice.matchesRecord(prev);
            boolean cryptoSameDevice = currentDevice != null && currentDevice.matchesCryptographically(prev);

            if (familiarCache == null) {
                familiarCache = effectivePolicy.familiarCountryMinAgeHours() > 0
                        && familiarCountryLookup != null
                        && familiarCountryLookup.test(currentCountry);
            }
            boolean familiar = familiarCache;

            if (!classification.hosting()) {
                if (familiar) {
                    // Regional familiarity suppresses roaming noise (< familiarDiffDeviceMinDistanceKm).
                    // Intercontinental jumps (>= 3000 km) are NOT suppressed solely on country + UA equality
                    // because modern frozen User-Agents collide across millions of users — UNLESS:
                    //   (a) the exact non-shared browser cookie matches AND has clean history (>24h old), OR
                    //   (b) the user has clean history (>24h old) on this exact non-hosting, non-VPN ASN
                    //       in this country AND the device matches.
                    if (distanceKm < 0.0 || distanceKm < effectivePolicy.familiarDiffDeviceMinDistanceKm()) {
                        if (suppressedFromCountries == null) {
                            suppressedFromCountries = new HashSet<>();
                        }
                        suppressedFromCountries.add(prevCountry);
                        continue;
                    }
                    if (cryptoSameDevice
                            && effectivePolicy.familiarCountryMinAgeHours() > 0
                            && familiarDeviceLookup != null) {
                        if (familiarDeviceCache == null) {
                            familiarDeviceCache = familiarDeviceLookup.getAsBoolean();
                        }
                        if (familiarDeviceCache) {
                            if (suppressedFromCountries == null) {
                                suppressedFromCountries = new HashSet<>();
                            }
                            suppressedFromCountries.add(prevCountry);
                            continue;
                        }
                    }
                    if (sameDevice
                            && currentAsn != null
                            && effectivePolicy.familiarCountryMinAgeHours() > 0
                            && familiarAsnLookup != null) {
                        if (familiarAsnCache == null) {
                            familiarAsnCache = familiarAsnLookup.test(currentAsn, currentCountry);
                        }
                        if (familiarAsnCache) {
                            if (suppressedFromCountries == null) {
                                suppressedFromCountries = new HashSet<>();
                            }
                            suppressedFromCountries.add(prevCountry);
                            continue;
                        }
                    }
                } else if (sameDevice
                        && distanceKm >= 0.0
                        && effectivePolicy.sameDeviceMinDistanceKm() > 0.0
                        && distanceKm < effectivePolicy.sameDeviceMinDistanceKm()) {
                    if (suppressedFromCountries == null) {
                        suppressedFromCountries = new HashSet<>();
                    }
                    suppressedFromCountries.add(prevCountry);
                    continue;
                }
            }

            return new DetectionResult(
                    true,
                    prevCountry,
                    deltaSeconds,
                    Math.max(0.0, distanceKm),
                    impliedSpeedKmh,
                    sameDevice,
                    familiar
            );
        }

        return DetectionResult.NONE;
    }

    private static boolean isExcludedPrevious(
            LoginRecordEntity prev,
            NetworkIntelProvider networkIntel,
            boolean suppressOnVpn
    ) {
        int flags = prev.getRiskFlags();
        if (RiskFlags.hasFlag(flags, RiskFlags.PRE_MFA_ATTEMPT)
                || RiskFlags.hasFlag(flags, RiskFlags.RELAY)) {
            return true;
        }
        if (suppressOnVpn && RiskFlags.hasFlag(flags, RiskFlags.VPN)) {
            return true;
        }
        if (networkIntel != null) {
            Long prevAsn = prev.getAsn() != null ? prev.getAsn().getAsn() : null;
            NetworkClassification prevClass = networkIntel.classify(prev.getIpAddress(), prevAsn);
            // Physical campus (trusted && !trustedVpn) IS a valid physical anchor; only institutional VPNs & relays are excluded
            if (prevClass.trustedVpn() || prevClass.relay()) {
                return true;
            }
            if (suppressOnVpn && prevClass.vpn()) {
                return true;
            }
        }
        return false;
    }
}
