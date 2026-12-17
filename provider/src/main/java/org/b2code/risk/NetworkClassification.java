package org.b2code.risk;

/**
 * Network classification result for an IP address + ASN pair.
 *
 * <ul>
 *   <li>{@code trusted}: Physical campus / private network or institutional VPN (exempt from commercial VPN/hosting tags and country MFA).</li>
 *   <li>{@code trustedVpn}: Institutional VPN pool (subset of {@code trusted}); excluded from impossible-travel anchor/target checks because the user may be physically abroad while tunneling through campus.</li>
 *   <li>{@code relay}: Privacy relay (Apple iCloud Private Relay, Cloudflare WARP).</li>
 *   <li>{@code vpn}: Commercial VPN endpoint.</li>
 *   <li>{@code hosting}: Datacenter / VPS / cloud hosting endpoint.</li>
 * </ul>
 */
public record NetworkClassification(
        boolean trusted,
        boolean trustedVpn,
        boolean relay,
        boolean vpn,
        boolean hosting
) {
    public static final NetworkClassification NONE = new NetworkClassification(false, false, false, false, false);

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
