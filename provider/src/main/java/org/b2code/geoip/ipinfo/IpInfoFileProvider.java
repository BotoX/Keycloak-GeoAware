package org.b2code.geoip.ipinfo;

import com.maxmind.db.Reader;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.CountryResolver;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.persistence.entity.AsnEntity;
import org.keycloak.common.util.Environment;
import org.keycloak.models.KeycloakSession;
import org.keycloak.tracing.TracingProvider;
import org.keycloak.tracing.TracingProviderUtil;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.function.Supplier;

@JBossLog
public class IpInfoFileProvider implements GeoIpProvider {

    private final Supplier<Reader> readerSupplier;
    private final TracingProvider tracingProvider;
    private final boolean lookupPrivateAddresses;

    public IpInfoFileProvider(KeycloakSession session, Supplier<Reader> readerSupplier) {
        this(
                readerSupplier,
                session != null ? TracingProviderUtil.getTracingProvider(session) : null,
                isDevMode()
        );
    }

    IpInfoFileProvider(Supplier<Reader> readerSupplier, TracingProvider tracingProvider, boolean lookupPrivateAddresses) {
        this.readerSupplier = readerSupplier;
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

        InetAddress inetAddress = resolveAddress(ipAddress);
        if (inetAddress == null) {
            return GeoIpInfo.empty(ipAddress);
        }

        if (!lookupPrivateAddresses && isLocalOrPrivate(inetAddress)) {
            log.debugf("Skipping IPinfo lookup for local/private address '%s'", ipAddress);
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
            return new GeoIpInfo(
                    ipAddress,
                    countryCode,
                    country,
                    AsnEntity.parseAsn(result.asn()),
                    blankToNull(result.asDomain()),
                    blankToNull(result.asName())
            );
        } catch (Exception e) {
            log.errorf(e, "Error while performing IPinfo Lite lookup for '%s'", ipAddress);
            return GeoIpInfo.empty(ipAddress);
        }
    }

    private static InetAddress resolveAddress(String ipAddress) {
        try {
            return InetAddress.getByName(ipAddress.trim());
        } catch (UnknownHostException e) {
            log.warnf("Failed to parse IP address '%s': %s", ipAddress, e.getMessage());
            return null;
        }
    }

    private static boolean isLocalOrPrivate(InetAddress address) {
        return address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress();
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
