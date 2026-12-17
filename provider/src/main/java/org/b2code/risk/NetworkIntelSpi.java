package org.b2code.risk;

import com.google.auto.service.AutoService;
import org.b2code.PluginConstants;
import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

@AutoService(Spi.class)
public class NetworkIntelSpi implements Spi {

    public static final String NAME = PluginConstants.PLUGIN_NAME_LOWER_CASE + "-network-intel";

    @Override
    public boolean isInternal() {
        return false;
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public Class<? extends Provider> getProviderClass() {
        return NetworkIntelProvider.class;
    }

    @Override
    public Class<? extends ProviderFactory> getProviderFactoryClass() {
        return NetworkIntelProviderFactory.class;
    }
}
