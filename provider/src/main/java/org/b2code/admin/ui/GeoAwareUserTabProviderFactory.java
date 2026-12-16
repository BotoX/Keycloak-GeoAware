package org.b2code.admin.ui;

import com.google.auto.service.AutoService;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.ui.extend.UiTabProvider;
import org.keycloak.services.ui.extend.UiTabProviderFactory;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Registers the "GeoAware" tab under Users -> &lt;user&gt; via Keycloak's Declarative UI SPI.
 * Requires --features=declarative-ui on Keycloak 26.8.x.
 */
@SuppressWarnings("rawtypes")
@AutoService(UiTabProviderFactory.class)
public class GeoAwareUserTabProviderFactory extends ServerInfoAwareFactory
        implements UiTabProviderFactory<ComponentModel>, UiTabProvider {

    public static final String PROVIDER_ID = PluginConstants.PLUGIN_NAME_LOWER_CASE;
    public static final String USER_TAB_PATH = "/:realm/users/:id/:tab";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getPath() {
        return USER_TAB_PATH;
    }

    @Override
    public Map<String, String> getParams() {
        return Map.of("tab", PROVIDER_ID);
    }

    @Override
    public String getHelpText() {
        return "Displays GeoAware login history for this user.";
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
