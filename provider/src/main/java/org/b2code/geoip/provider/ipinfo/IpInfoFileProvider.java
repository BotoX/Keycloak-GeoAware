package org.b2code.geoip.provider.ipinfo;

import java.net.InetAddress;
import java.util.Optional;

import org.b2code.geoip.cache.CachingGeoIpProvider;
import org.b2code.geoip.persistence.entity.GeoIpInfo;
import org.keycloak.models.KeycloakSession;

import com.maxmind.db.Reader;

import lombok.extern.jbosslog.JBossLog;

@JBossLog
public class IpInfoFileProvider extends CachingGeoIpProvider {

    private final Reader reader;

    public IpInfoFileProvider(KeycloakSession session, Reader reader) {
        super(session);
        if (reader == null) {
            throw new RuntimeException("GeoIp2Provider is not initialized");
        }
        this.reader = reader;
    }

    public Optional<GeoIpInfo> getIpInfoImpl(String ipAddress) {
        if (null == reader) {
            log.warn("IpInfoFile GeoIP provider not initialized");
            return Optional.empty();
        }
        try {
            InetAddress address = InetAddress.getByName(ipAddress);
            IpInfoLiteResult ipInfoResponse = reader.get(address, IpInfoLiteResult.class);
            return Optional.ofNullable(IpInfoHelper.map(ipInfoResponse, ipAddress));
        } catch (Exception e) {
            log.error("Error while performing GeoIP lookup", e);
        }

        return Optional.empty();
    }
}
