package org.b2code.authentication;

import com.google.auto.service.AutoService;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.util.List;

@AutoService(AuthenticatorFactory.class)
public class UnknownLocationConditionalAuthenticatorFactory extends ServerInfoAwareFactory implements ConditionalAuthenticatorFactory {

    public static final String PROVIDER_ID = PluginConstants.PLUGIN_NAME_LOWER_CASE + "-condition-unknown-location";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property()
            .name(UnknownLocationConditionalAuthenticator.LOOKBACK_DAYS_CONFIG_KEY)
            .label("Lookback days")
            .helpText("Number of past days of login history to check for the country. Set to 0 to check the full configured retention period.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(String.valueOf(UnknownLocationConditionalAuthenticator.DEFAULT_LOOKBACK_DAYS))
            .add()
            .property()
            .name(UnknownLocationConditionalAuthenticator.NEGATE_CONFIG_KEY)
            .label("Negate output")
            .helpText("Apply a logical NOT to the condition result.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .build();

    @Override
    public ConditionalAuthenticator getSingleton() {
        return UnknownLocationConditionalAuthenticator.SINGLETON;
    }

    @Override
    public String getDisplayType() {
        return "Condition - " + PluginConstants.PLUGIN_NAME + " Unknown location";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES.clone();
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Triggers when the user logs in from a country not present in their GeoAware login history.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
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

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
