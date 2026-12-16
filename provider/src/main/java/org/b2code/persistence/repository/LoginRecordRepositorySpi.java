package org.b2code.persistence.repository;

import com.google.auto.service.AutoService;
import org.b2code.PluginConstants;
import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

@AutoService(Spi.class)
public class LoginRecordRepositorySpi implements Spi {

    public static final String SPI_NAME = PluginConstants.PLUGIN_NAME_LOWER_CASE + "-login-record-repository";

    @Override
    public boolean isInternal() {
        return true;
    }

    @Override
    public String getName() {
        return SPI_NAME;
    }

    @Override
    public Class<? extends Provider> getProviderClass() {
        return LoginRecordRepository.class;
    }

    @Override
    public Class<? extends ProviderFactory<?>> getProviderFactoryClass() {
        return LoginRecordRepositoryFactory.class;
    }
}
