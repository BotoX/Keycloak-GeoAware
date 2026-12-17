package org.b2code.risk;

import org.b2code.geoip.GeoIpInfo;
import org.keycloak.provider.Provider;

public interface NetworkIntelProvider extends Provider {

    NetworkClassification classify(String ipAddress, Long asn);

    default NetworkClassification classify(GeoIpInfo geoIpInfo) {
        if (geoIpInfo == null) {
            return NetworkClassification.NONE;
        }
        return classify(geoIpInfo.ip(), geoIpInfo.asn());
    }

    /**
     * Returns true when a jump *into* {@code countryCode} should not be flagged as impossible travel
     * (e.g. home country for home-routed mobile roaming SIMs returning from foreign Wi-Fi).
     */
    default boolean isIgnoredImpossibleTravelTarget(String countryCode) {
        return false;
    }

    /**
     * Policy controlling physics- and context-aware impossible travel detection.
     */
    default ImpossibleTravelPolicy getImpossibleTravelPolicy() {
        return ImpossibleTravelPolicy.DEFAULT;
    }

    /**
     * Default maximum lookback window in minutes for impossible travel detection.
     */
    default int getImpossibleTravelWindowMinutes() {
        return getImpossibleTravelPolicy().maxLookbackMinutes();
    }
}
