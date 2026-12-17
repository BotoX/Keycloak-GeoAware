package org.b2code.admin.ui;

import com.google.auto.service.AutoService;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.ui.extend.UiPageProvider;
import org.keycloak.services.ui.extend.UiPageProviderFactory;

import java.util.Collections;
import java.util.List;

/**
 * Registers the realm-wide "GeoAware" page in the Keycloak Admin Console sidebar
 * (/:realm/page-section/geoaware) via Keycloak's Declarative UI SPI.
 * Requires --features=declarative-ui on Keycloak 26.8.x.
 */
@SuppressWarnings("rawtypes")
@AutoService(UiPageProviderFactory.class)
public class GeoAwareRealmPageProviderFactory extends ServerInfoAwareFactory
        implements UiPageProviderFactory<ComponentModel>, UiPageProvider {

    public static final String PROVIDER_ID = PluginConstants.PLUGIN_NAME_LOWER_CASE;

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getHelpText() {
        return "Inspect realm-wide GeoAware login history, impossible travel alerts, and network classifications.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }

    @Override
    public ComponentModel create(KeycloakSession session, ComponentModel model) {
        return model;
    }

    @Override
    public void init(Config.Scope config) {
        // NOOP
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // NOOP
    }

    @Override
    public void close() {
        // NOOP
    }
}
