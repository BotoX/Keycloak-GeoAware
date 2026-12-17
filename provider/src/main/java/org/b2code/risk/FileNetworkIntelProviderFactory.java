package org.b2code.risk;

import com.google.auto.service.AutoService;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.b2code.persistence.entity.AsnEntity;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

@JBossLog
@AutoService(NetworkIntelProviderFactory.class)
public class FileNetworkIntelProviderFactory extends ServerInfoAwareFactory implements NetworkIntelProviderFactory {

    public static final String PROVIDER_ID = "file";

    private static final String DATA_PATH_PARAM = "dataPath";
    private static final String RELAY_FILE_PARAM = "relayFile";
    private static final String VPN_IPV4_FILE_PARAM = "vpnIpv4File";
    private static final String VPN_IPV6_FILE_PARAM = "vpnIpv6File";
    private static final String HOSTING_IPV4_FILE_PARAM = "hostingIpv4File";
    private static final String HOSTING_IPV6_FILE_PARAM = "hostingIpv6File";
    private static final String HOSTING_ASN_FILE_PARAM = "hostingAsnFile";
    private static final String TRUSTED_CIDRS_PARAM = "trustedCidrs";
    private static final String TRUSTED_ASNS_PARAM = "trustedAsns";
    private static final String RELAY_ASNS_PARAM = "relayAsns";
    private static final String IGNORED_TARGET_COUNTRIES_PARAM = "ignoredTargetCountries";
    private static final String IMPOSSIBLE_TRAVEL_MAX_LOOKBACK_HOURS_PARAM = "impossibleTravelMaxLookbackHours";
    private static final String IMPOSSIBLE_TRAVEL_WINDOW_MINUTES_PARAM = "impossibleTravelWindowMinutes";
    private static final String IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH_PARAM = "impossibleTravelMaxSpeedKmh";
    private static final String IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM_PARAM = "impossibleTravelMinDistanceKm";
    private static final String IMPOSSIBLE_TRAVEL_FAMILIAR_HOURS_PARAM = "impossibleTravelFamiliarCountryHours";
    private static final String IMPOSSIBLE_TRAVEL_FAMILIAR_DIFF_DEV_KM_PARAM = "impossibleTravelFamiliarDiffDeviceMinDistanceKm";
    private static final String IMPOSSIBLE_TRAVEL_SAME_DEV_KM_PARAM = "impossibleTravelSameDeviceMinDistanceKm";
    private static final String RELOAD_CHECK_INTERVAL_PARAM = "reloadCheckIntervalSeconds";

    static final String DEFAULT_RELAY_FILE = "icloud-private-relay.csv";
    static final String DEFAULT_VPN_IPV4_FILE = "vpn-ipv4.txt";
    static final String DEFAULT_VPN_IPV6_FILE = "vpn-ipv6.txt";
    static final String DEFAULT_HOSTING_IPV4_FILE = "datacenter-ipv4.txt";
    static final String DEFAULT_HOSTING_IPV6_FILE = "datacenter-ipv6.txt";
    static final String DEFAULT_HOSTING_ASN_FILE = "bad-asn-list.csv";
    static final String DEFAULT_RELAY_ASNS = "13335"; // Cloudflare WARP
    static final String DEFAULT_IGNORED_TARGET_COUNTRIES = "AT";
    private static final long DEFAULT_RELOAD_CHECK_INTERVAL_SECONDS = 300L;

    private static final List<String> BUILTIN_PRIVATE_CIDRS = List.of(
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "::1/128",
            "fc00::/7",
            "fe80::/10"
    );

    private record FileSignature(long mtimeMillis, long size) {
        static final FileSignature MISSING = new FileSignature(-1L, -1L);
    }

    private Config.Scope config;
    private CidrTrie trustedCidrs = buildTrustedCidrs(null);
    private Set<Long> trustedAsns = Set.of();
    private Set<Long> relayAsns = parseAsnSet(DEFAULT_RELAY_ASNS);
    private Set<String> ignoredTargetCountries = parseCountrySet(DEFAULT_IGNORED_TARGET_COUNTRIES);
    private ImpossibleTravelPolicy impossibleTravelPolicy = ImpossibleTravelPolicy.DEFAULT;

    private final AtomicReference<FileNetworkIntelProvider.FeedSnapshot> snapshotRef =
            new AtomicReference<>(FileNetworkIntelProvider.FeedSnapshot.EMPTY);
    private final AtomicLong lastCheckMillis = new AtomicLong(0L);
    private volatile FileSignature relaySig = FileSignature.MISSING;
    private volatile FileSignature vpnV4Sig = FileSignature.MISSING;
    private volatile FileSignature vpnV6Sig = FileSignature.MISSING;
    private volatile FileSignature hostingV4Sig = FileSignature.MISSING;
    private volatile FileSignature hostingV6Sig = FileSignature.MISSING;
    private volatile FileSignature hostingAsnSig = FileSignature.MISSING;

    @Override
    public NetworkIntelProvider create(KeycloakSession session) {
        return new FileNetworkIntelProvider(
                this::getSnapshot,
                trustedCidrs,
                trustedAsns,
                relayAsns,
                ignoredTargetCountries,
                impossibleTravelPolicy
        );
    }

    @Override
    public void init(Config.Scope config) {
        this.config = config;
        this.trustedCidrs = buildTrustedCidrs(config != null ? config.get(TRUSTED_CIDRS_PARAM) : null);
        this.trustedAsns = parseAsnSet(config != null ? config.get(TRUSTED_ASNS_PARAM) : null);
        this.relayAsns = parseAsnSet(config != null ? config.get(RELAY_ASNS_PARAM, DEFAULT_RELAY_ASNS) : DEFAULT_RELAY_ASNS);
        this.ignoredTargetCountries = parseCountrySet(
                config != null ? config.get(IGNORED_TARGET_COUNTRIES_PARAM, DEFAULT_IGNORED_TARGET_COUNTRIES) : DEFAULT_IGNORED_TARGET_COUNTRIES
        );
        this.impossibleTravelPolicy = buildImpossibleTravelPolicy(config);
    }

    private static ImpossibleTravelPolicy buildImpossibleTravelPolicy(Config.Scope config) {
        if (config == null) {
            return ImpossibleTravelPolicy.DEFAULT;
        }
        int maxLookbackMinutes = ImpossibleTravelPolicy.DEFAULT_MAX_LOOKBACK_MINUTES;
        String rawLookbackHours = config.get(IMPOSSIBLE_TRAVEL_MAX_LOOKBACK_HOURS_PARAM);
        String rawWindowMinutes = config.get(IMPOSSIBLE_TRAVEL_WINDOW_MINUTES_PARAM);
        if (rawLookbackHours != null && !rawLookbackHours.isBlank()) {
            maxLookbackMinutes = Math.max(1, parseIntOrDefault(rawLookbackHours, ImpossibleTravelPolicy.DEFAULT_MAX_LOOKBACK_HOURS)) * 60;
        } else if (rawWindowMinutes != null && !rawWindowMinutes.isBlank()) {
            maxLookbackMinutes = Math.max(1, parseIntOrDefault(rawWindowMinutes, ImpossibleTravelPolicy.DEFAULT_MAX_LOOKBACK_MINUTES));
        }

        double maxSpeedKmh = Math.max(50.0, parseDoubleOrDefault(
                config.get(IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH_PARAM),
                ImpossibleTravelPolicy.DEFAULT_MAX_SPEED_KMH));
        double minDistanceKm = Math.max(0.0, parseDoubleOrDefault(
                config.get(IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM_PARAM),
                ImpossibleTravelPolicy.DEFAULT_MIN_DISTANCE_KM));
        int familiarCountryMinAgeHours = Math.max(0, parseIntOrDefault(
                config.get(IMPOSSIBLE_TRAVEL_FAMILIAR_HOURS_PARAM),
                ImpossibleTravelPolicy.DEFAULT_FAMILIAR_COUNTRY_MIN_AGE_HOURS));
        double familiarDiffDeviceMinDistanceKm = Math.max(0.0, parseDoubleOrDefault(
                config.get(IMPOSSIBLE_TRAVEL_FAMILIAR_DIFF_DEV_KM_PARAM),
                ImpossibleTravelPolicy.DEFAULT_FAMILIAR_DIFF_DEVICE_MIN_DISTANCE_KM));
        double sameDeviceMinDistanceKm = Math.max(0.0, parseDoubleOrDefault(
                config.get(IMPOSSIBLE_TRAVEL_SAME_DEV_KM_PARAM),
                ImpossibleTravelPolicy.DEFAULT_SAME_DEVICE_MIN_DISTANCE_KM));

        return new ImpossibleTravelPolicy(
                maxLookbackMinutes,
                maxSpeedKmh,
                minDistanceKm,
                familiarCountryMinAgeHours,
                familiarDiffDeviceMinDistanceKm,
                sameDeviceMinDistanceKm,
                true
        );
    }

    private static int parseIntOrDefault(String raw, int defaultValue) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private static double parseDoubleOrDefault(String raw, double defaultValue) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            double val = Double.parseDouble(raw.trim());
            return Double.isFinite(val) ? val : defaultValue;
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        reloadIfNeeded(true);
    }

    FileNetworkIntelProvider.FeedSnapshot getSnapshot() {
        reloadIfNeeded(false);
        return snapshotRef.get();
    }

    void reloadIfNeeded(boolean force) {
        long intervalMillis = getReloadCheckIntervalSeconds() * 1000L;
        long now = System.currentTimeMillis();
        if (!force) {
            if (intervalMillis <= 0) {
                return;
            }
            long prev = lastCheckMillis.get();
            if (now - prev < intervalMillis || !lastCheckMillis.compareAndSet(prev, now)) {
                return;
            }
        } else {
            lastCheckMillis.set(now);
        }

        Path dir = resolveDataDir();
        Path relayPath = resolveOptionalFile(dir, getParam(RELAY_FILE_PARAM, DEFAULT_RELAY_FILE));
        Path vpnV4Path = resolveOptionalFile(dir, getParam(VPN_IPV4_FILE_PARAM, DEFAULT_VPN_IPV4_FILE));
        Path vpnV6Path = resolveOptionalFile(dir, getParam(VPN_IPV6_FILE_PARAM, DEFAULT_VPN_IPV6_FILE));
        Path hostingV4Path = resolveOptionalFile(dir, getParam(HOSTING_IPV4_FILE_PARAM, DEFAULT_HOSTING_IPV4_FILE));
        Path hostingV6Path = resolveOptionalFile(dir, getParam(HOSTING_IPV6_FILE_PARAM, DEFAULT_HOSTING_IPV6_FILE));
        Path hostingAsnPath = resolveOptionalFile(dir, getParam(HOSTING_ASN_FILE_PARAM, DEFAULT_HOSTING_ASN_FILE));

        FileSignature newRelaySig = signatureOf(relayPath);
        FileSignature newVpnV4Sig = signatureOf(vpnV4Path);
        FileSignature newVpnV6Sig = signatureOf(vpnV6Path);
        FileSignature newHostingV4Sig = signatureOf(hostingV4Path);
        FileSignature newHostingV6Sig = signatureOf(hostingV6Path);
        FileSignature newHostingAsnSig = signatureOf(hostingAsnPath);

        if (!force
                && Objects.equals(newRelaySig, relaySig)
                && Objects.equals(newVpnV4Sig, vpnV4Sig)
                && Objects.equals(newVpnV6Sig, vpnV6Sig)
                && Objects.equals(newHostingV4Sig, hostingV4Sig)
                && Objects.equals(newHostingV6Sig, hostingV6Sig)
                && Objects.equals(newHostingAsnSig, hostingAsnSig)) {
            return;
        }

        synchronized (this) {
            FileNetworkIntelProvider.FeedSnapshot current = snapshotRef.get();

            CidrTrie nextRelay = current.relayCidrs();
            if (force || !Objects.equals(newRelaySig, relaySig)) {
                nextRelay = loadCidrFeed(relayPath, true);
            }

            CidrTrie nextVpn = current.vpnCidrs();
            if (force || !Objects.equals(newVpnV4Sig, vpnV4Sig) || !Objects.equals(newVpnV6Sig, vpnV6Sig)) {
                CidrTrie combinedVpn = new CidrTrie();
                loadCidrsInto(vpnV4Path, false, combinedVpn);
                loadCidrsInto(vpnV6Path, false, combinedVpn);
                nextVpn = combinedVpn;
            }

            CidrTrie nextHostingCidrs = current.hostingCidrs();
            if (force || !Objects.equals(newHostingV4Sig, hostingV4Sig) || !Objects.equals(newHostingV6Sig, hostingV6Sig)) {
                CidrTrie combinedHosting = new CidrTrie();
                loadCidrsInto(hostingV4Path, false, combinedHosting);
                loadCidrsInto(hostingV6Path, false, combinedHosting);
                nextHostingCidrs = combinedHosting;
            }

            Set<Long> nextHostingAsns = current.hostingAsns();
            if (force || !Objects.equals(newHostingAsnSig, hostingAsnSig)) {
                nextHostingAsns = loadHostingAsns(hostingAsnPath);
            }

            snapshotRef.set(new FileNetworkIntelProvider.FeedSnapshot(nextRelay, nextVpn, nextHostingCidrs, nextHostingAsns));
            relaySig = newRelaySig;
            vpnV4Sig = newVpnV4Sig;
            vpnV6Sig = newVpnV6Sig;
            hostingV4Sig = newHostingV4Sig;
            hostingV6Sig = newHostingV6Sig;
            hostingAsnSig = newHostingAsnSig;

            log.infof("Loaded GeoAware network intel feeds from '%s': relayCidrs=%d, vpnCidrs=%d, hostingCidrs=%d, hostingAsns=%d, relayAsns=%d, trustedCidrs=%d",
                    dir.toAbsolutePath(),
                    nextRelay.size(),
                    nextVpn.size(),
                    nextHostingCidrs.size(),
                    nextHostingAsns.size(),
                    relayAsns.size(),
                    trustedCidrs.size());
        }
    }

    static CidrTrie loadCidrFeed(Path file, boolean csvFirstColumn) {
        CidrTrie trie = new CidrTrie();
        loadCidrsInto(file, csvFirstColumn, trie);
        return trie;
    }

    private static void loadCidrsInto(Path file, boolean csvFirstColumn, CidrTrie trie) {
        if (file == null || !Files.isRegularFile(file) || !Files.isReadable(file)) {
            return;
        }
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String token = trimmed;
                if (csvFirstColumn) {
                    int comma = trimmed.indexOf(',');
                    token = comma >= 0 ? trimmed.substring(0, comma).trim() : trimmed;
                    token = stripQuotes(token);
                }
                trie.addCidr(token);
            }
        } catch (IOException e) {
            log.warnf(e, "Failed to read CIDR feed '%s'", file.toAbsolutePath());
        }
    }

    static Set<Long> loadHostingAsns(Path file) {
        if (file == null || !Files.isRegularFile(file) || !Files.isReadable(file)) {
            return Set.of();
        }
        Set<Long> asns = new HashSet<>();
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                int comma = trimmed.indexOf(',');
                String firstCol = stripQuotes(comma >= 0 ? trimmed.substring(0, comma).trim() : trimmed);
                Long parsed = AsnEntity.parseAsn(firstCol);
                if (parsed != null) {
                    asns.add(parsed);
                }
            }
        } catch (IOException e) {
            log.warnf(e, "Failed to read hosting ASN feed '%s'", file.toAbsolutePath());
        }
        return Set.copyOf(asns);
    }

    private static CidrTrie buildTrustedCidrs(String configured) {
        CidrTrie trie = new CidrTrie();
        for (String cidr : BUILTIN_PRIVATE_CIDRS) {
            trie.addCidr(cidr);
        }
        if (configured != null && !configured.isBlank()) {
            for (String token : configured.split("[,;\\s]+")) {
                if (!token.isBlank()) {
                    trie.addCidr(token);
                }
            }
        }
        return trie;
    }

    static Set<Long> parseAsnSet(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<Long> set = new HashSet<>();
        for (String token : raw.split("[,;\\s]+")) {
            Long parsed = AsnEntity.parseAsn(token);
            if (parsed != null) {
                set.add(parsed);
            }
        }
        return Set.copyOf(set);
    }

    static Set<String> parseCountrySet(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> set = new HashSet<>();
        for (String token : raw.split("[,;\\s]+")) {
            String normalized = token.trim().toUpperCase(Locale.ROOT);
            if (normalized.length() == 2) {
                set.add(normalized);
            }
        }
        return Set.copyOf(set);
    }

    private Path resolveDataDir() {
        String configured = config != null ? config.get(DATA_PATH_PARAM) : null;
        if (configured != null && !configured.isBlank()) {
            return Path.of(configured.trim());
        }
        Path systemGeoIp = Path.of("/var/lib/GeoIP");
        if (Files.isDirectory(systemGeoIp)) {
            return systemGeoIp;
        }
        String homeDir = System.getProperty("kc.home.dir");
        Path base = (homeDir != null && !homeDir.isBlank()) ? Path.of(homeDir, "data") : Path.of(".");
        return base.resolve(PluginConstants.PLUGIN_NAME_LOWER_CASE);
    }

    private static Path resolveOptionalFile(Path dir, String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        Path p = Path.of(name.trim());
        return p.isAbsolute() ? p : dir.resolve(p);
    }

    private static FileSignature signatureOf(Path path) {
        if (path == null || !Files.isRegularFile(path) || !Files.isReadable(path)) {
            return FileSignature.MISSING;
        }
        try {
            return new FileSignature(Files.getLastModifiedTime(path).toMillis(), Files.size(path));
        } catch (IOException e) {
            return FileSignature.MISSING;
        }
    }

    private static String stripQuotes(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }

    private String getParam(String name, String defaultValue) {
        return config != null ? config.get(name, defaultValue) : defaultValue;
    }

    private long getReloadCheckIntervalSeconds() {
        return config != null
                ? config.getLong(RELOAD_CHECK_INTERVAL_PARAM, DEFAULT_RELOAD_CHECK_INTERVAL_SECONDS)
                : DEFAULT_RELOAD_CHECK_INTERVAL_SECONDS;
    }

    @Override
    public void close() {
        // NOOP
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
