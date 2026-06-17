package org.b2code.geoip.provider.mock;

import com.google.auto.service.AutoService;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.b2code.geoip.provider.GeoIpProvider;
import org.b2code.geoip.provider.GeoIpProviderFactory;
import org.b2code.geoip.provider.ipinfo.IpInfoFileProviderFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.quarkus.runtime.Environment;

import java.util.Optional;

@JBossLog
@AutoService(GeoIpProviderFactory.class)
public class MockGeoipProviderFactory extends ServerInfoAwareFactory implements GeoIpProviderFactory {

    private static final String PROVIDER_ID = "mock";
    private static final String PROVIDER_IMPL_NAME_CONFIG_PARM = "provider";

    private Config.Scope config;
    private GeoIpProviderFactory factory;

    @Override
    public GeoIpProvider create(KeycloakSession keycloakSession) {
        if (!Environment.isDevMode()) {
            throw new IllegalStateException("The 'mock' GeoIP provider can only be used in dev mode");
        }
        log.warnf("Using '%s' GeoIP provider. This should only be used for development and testing purposes.", PROVIDER_ID);
        String providerName = config.get(PROVIDER_IMPL_NAME_CONFIG_PARM);
        if (factory == null) {
            GeoIpProviderFactory newFactory = getProviderFactory(providerName);
            if (newFactory == null) {
                throw new IllegalStateException("No GeoIP provider factory found for name: " + providerName);
            }
            newFactory.init(Config.scope("geoaware-geoip--" + providerName));
            newFactory.postInit(keycloakSession.getKeycloakSessionFactory());
            this.factory = newFactory;
        }

        log.infof("Using provider: %s", providerName);
        GeoIpProvider provider = factory.create(keycloakSession);

        return Optional.ofNullable(keycloakSession.getContext())
                .map(KeycloakContext::getRealm)
                .map(realm -> realm.getAttribute(PluginConstants.PLUGIN_NAME_LOWER_CASE + "-mock-ip"))
                .map(mockIp -> new DelegatingGeoIpProvider(provider, mockIp))
                .orElseGet(() -> new DelegatingGeoIpProvider(provider, null));
    }

    private GeoIpProviderFactory getProviderFactory(String name) {
        switch (name) {
            case IpInfoFileProviderFactory.PROVIDER_ID -> {
                return new IpInfoFileProviderFactory();
            }
            default -> {
                log.warn("Unknown GeoIP provider factory: " + name);
                return null;
            }
        }
    }

    @Override
    public void init(Config.Scope scope) {
        this.config = scope;
    }

    @Override
    public void postInit(KeycloakSessionFactory keycloakSessionFactory) {

    }

    @Override
    public void close() {
        if (factory != null) {
            factory.close();
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
