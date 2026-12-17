package org.b2code.geoip.ipinfo;

import com.maxmind.db.Reader;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.CountryResolver;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.risk.CidrTrie;
import org.keycloak.common.util.Environment;
import org.keycloak.models.KeycloakSession;
import org.keycloak.tracing.TracingProvider;
import org.keycloak.tracing.TracingProviderUtil;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Map;
import java.util.function.Supplier;

@JBossLog
public class IpInfoFileProvider implements GeoIpProvider {

    public record AsnOverride(String asName, String asDomain) {
    }

    private final Supplier<Reader> readerSupplier;
    private final Supplier<Map<Long, AsnOverride>> asnOverridesSupplier;
    private final TracingProvider tracingProvider;
    private final boolean lookupPrivateAddresses;

    public IpInfoFileProvider(KeycloakSession session, Supplier<Reader> readerSupplier) {
        this(session, readerSupplier, Map::of);
    }

    public IpInfoFileProvider(
            KeycloakSession session,
            Supplier<Reader> readerSupplier,
            Supplier<Map<Long, AsnOverride>> asnOverridesSupplier
    ) {
        this(
                readerSupplier,
                asnOverridesSupplier,
                session != null ? TracingProviderUtil.getTracingProvider(session) : null,
                isDevMode()
        );
    }

    IpInfoFileProvider(Supplier<Reader> readerSupplier, TracingProvider tracingProvider, boolean lookupPrivateAddresses) {
        this(readerSupplier, Map::of, tracingProvider, lookupPrivateAddresses);
    }

    IpInfoFileProvider(
            Supplier<Reader> readerSupplier,
            Supplier<Map<Long, AsnOverride>> asnOverridesSupplier,
            TracingProvider tracingProvider,
            boolean lookupPrivateAddresses
    ) {
        this.readerSupplier = readerSupplier;
        this.asnOverridesSupplier = asnOverridesSupplier != null ? asnOverridesSupplier : Map::of;
        this.tracingProvider = tracingProvider;
        this.lookupPrivateAddresses = lookupPrivateAddresses;
    }

    @Override
    public GeoIpInfo getIpInfo(String ipAddress) {
        if (tracingProvider != null) {
            return tracingProvider.trace(IpInfoFileProvider.class, "getIpInfo", span -> {
                return lookup(ipAddress);
            });
        }
        return lookup(ipAddress);
    }

    private GeoIpInfo lookup(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return GeoIpInfo.empty(ipAddress);
        }

        byte[] rawBytes = CidrTrie.parseIpLiteral(ipAddress);
        if (rawBytes == null) {
            log.debugf("Ignoring non-literal IP address '%s'", ipAddress);
            return GeoIpInfo.empty(ipAddress);
        }

        if (!lookupPrivateAddresses && CidrTrie.isLocalOrPrivate(rawBytes)) {
            log.debugf("Skipping IPinfo lookup for local/private address '%s'", ipAddress);
            return GeoIpInfo.empty(ipAddress);
        }

        InetAddress inetAddress;
        try {
            inetAddress = InetAddress.getByAddress(rawBytes);
        } catch (UnknownHostException e) {
            return GeoIpInfo.empty(ipAddress);
        }

        Reader reader = readerSupplier.get();
        if (reader == null) {
            log.warn("IPinfo Lite MMDB reader is not initialized");
            return GeoIpInfo.empty(ipAddress);
        }

        try {
            IpInfoLiteResult result = reader.get(inetAddress, IpInfoLiteResult.class);
            if (result == null) {
                return GeoIpInfo.empty(ipAddress);
            }
            String countryCode = normalizeCountryCode(result.countryCode());
            String country = result.country() != null && !result.country().isBlank()
                    ? result.country().trim()
                    : CountryResolver.resolveName(countryCode);
            Long asn = AsnEntity.parseAsn(result.asn());
            String asDomain = blankToNull(result.asDomain());
            String asName = blankToNull(result.asName());
            if (asn != null) {
                Map<Long, AsnOverride> overrides = asnOverridesSupplier.get();
                AsnOverride override = overrides != null ? overrides.get(asn) : null;
                if (override != null) {
                    if (override.asName() != null) {
                        asName = override.asName();
                    }
                    if (override.asDomain() != null) {
                        asDomain = override.asDomain();
                    }
                }
            }
            return new GeoIpInfo(
                    ipAddress,
                    countryCode,
                    country,
                    asn,
                    asDomain,
                    asName
            );
        } catch (Exception e) {
            log.errorf(e, "Error while performing IPinfo Lite lookup for '%s'", ipAddress);
            return GeoIpInfo.empty(ipAddress);
        }
    }

    private static boolean isDevMode() {
        return Environment.isDevMode() || "dev".equals(System.getProperty("kc.profile"));
    }

    private static String normalizeCountryCode(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String trimmed = raw.trim().toUpperCase(Locale.ROOT);
        return trimmed.length() == 2 ? trimmed : null;
    }

    private static String blankToNull(String value) {
        return value != null && !value.isBlank() ? value.trim() : null;
    }

    @Override
    public void close() {
        // Reader lifecycle is managed by IpInfoFileProviderFactory
    }
}
