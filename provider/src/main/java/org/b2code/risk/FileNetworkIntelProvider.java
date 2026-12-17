package org.b2code.risk;

import java.util.Set;
import java.util.function.Supplier;

public class FileNetworkIntelProvider implements NetworkIntelProvider {

    record FeedSnapshot(CidrTrie relayCidrs, CidrTrie vpnCidrs, CidrTrie hostingCidrs, Set<Long> hostingAsns) {
        static final FeedSnapshot EMPTY = new FeedSnapshot(new CidrTrie(), new CidrTrie(), new CidrTrie(), Set.of());
    }

    private final Supplier<FeedSnapshot> feedSnapshotSupplier;
    private final CidrTrie trustedCidrs;
    private final CidrTrie trustedVpnCidrs;
    private final Set<Long> trustedAsns;
    private final Set<Long> relayAsns;
    private final Set<Long> vpnAsns;
    private final Set<String> ignoredTargetCountries;
    private final ImpossibleTravelPolicy impossibleTravelPolicy;

    FileNetworkIntelProvider(
            Supplier<FeedSnapshot> feedSnapshotSupplier,
            CidrTrie trustedCidrs,
            CidrTrie trustedVpnCidrs,
            Set<Long> trustedAsns,
            Set<Long> relayAsns,
            Set<Long> vpnAsns,
            Set<String> ignoredTargetCountries,
            ImpossibleTravelPolicy impossibleTravelPolicy
    ) {
        this.feedSnapshotSupplier = feedSnapshotSupplier;
        this.trustedCidrs = trustedCidrs;
        this.trustedVpnCidrs = trustedVpnCidrs != null ? trustedVpnCidrs : new CidrTrie();
        this.trustedAsns = trustedAsns;
        this.relayAsns = relayAsns;
        this.vpnAsns = vpnAsns != null ? vpnAsns : Set.of();
        this.ignoredTargetCountries = ignoredTargetCountries;
        this.impossibleTravelPolicy = impossibleTravelPolicy != null
                ? impossibleTravelPolicy
                : ImpossibleTravelPolicy.DEFAULT;
    }

    @Override
    public NetworkClassification classify(String ipAddress, Long asn) {
        byte[] ipBytes = CidrTrie.parseIpLiteral(ipAddress != null ? ipAddress.trim() : null);

        if (ipBytes != null && trustedVpnCidrs.containsBytes(ipBytes)) {
            return new NetworkClassification(true, true, false, false, false);
        }

        boolean trusted = (ipBytes != null && trustedCidrs.containsBytes(ipBytes))
                || (asn != null && trustedAsns.contains(asn));
        if (trusted) {
            return new NetworkClassification(true, false, false, false, false);
        }

        FeedSnapshot feeds = feedSnapshotSupplier.get();
        if (feeds == null) {
            feeds = FeedSnapshot.EMPTY;
        }

        boolean relay = (asn != null && relayAsns.contains(asn))
                || (ipBytes != null && feeds.relayCidrs().containsBytes(ipBytes));
        if (relay) {
            return new NetworkClassification(false, false, true, false, false);
        }

        boolean vpn = (asn != null && vpnAsns.contains(asn))
                || (ipBytes != null && feeds.vpnCidrs().containsBytes(ipBytes));
        boolean hostingCidrMatch = !vpn && ipBytes != null && feeds.hostingCidrs().containsBytes(ipBytes);
        boolean hostingAsnMatch = !vpn && asn != null && feeds.hostingAsns().contains(asn);
        boolean hosting = hostingCidrMatch || hostingAsnMatch;
        return new NetworkClassification(false, false, false, vpn, hosting);
    }

    @Override
    public boolean isIgnoredImpossibleTravelTarget(String countryCode) {
        String normalized = CountryGeo.normalize(countryCode);
        return normalized != null && ignoredTargetCountries.contains(normalized);
    }

    @Override
    public ImpossibleTravelPolicy getImpossibleTravelPolicy() {
        return impossibleTravelPolicy;
    }

    @Override
    public void close() {
        // NOOP
    }
}
