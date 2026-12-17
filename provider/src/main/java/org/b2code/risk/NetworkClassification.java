package org.b2code.risk;

/**
 * Network classification result for an IP address + ASN pair.
 */
public record NetworkClassification(
        boolean trusted,
        boolean relay,
        boolean vpn,
        boolean hosting
) {
    public static final NetworkClassification NONE = new NetworkClassification(false, false, false, false);

    public int toRiskFlags() {
        int flags = RiskFlags.NONE;
        if (vpn) {
            flags |= RiskFlags.VPN;
        }
        if (hosting) {
            flags |= RiskFlags.HOSTING;
        }
        if (relay) {
            flags |= RiskFlags.RELAY;
        }
        return flags;
    }
}
