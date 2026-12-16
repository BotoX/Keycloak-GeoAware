package org.b2code.authentication;

import com.google.auto.service.AutoService;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.util.List;

@AutoService(AuthenticatorFactory.class)
public class IpAuthenticatorFactory extends ServerInfoAwareFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = PluginConstants.PLUGIN_NAME_LOWER_CASE + "-ip";
    public static final String DISPLAY_TYPE = PluginConstants.PLUGIN_NAME + " IP";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property()
            .name(IpAuthenticator.CONDITION_CONFIG_KEY)
            .label("Condition")
            .helpText("Condition under which the configured actions are executed.")
            .type(ProviderConfigProperty.LIST_TYPE)
            .options(
                    IpAuthenticator.CONDITION_UNKNOWN_LOCATION,
                    IpAuthenticator.CONDITION_ALWAYS,
                    IpAuthenticator.CONDITION_NEVER
            )
            .defaultValue(IpAuthenticator.CONDITION_UNKNOWN_LOCATION)
            .required(true)
            .add()
            .property()
            .name(IpAuthenticator.ACTION_CONFIG_KEY)
            .label("Action")
            .helpText("Actions executed when the condition matches.")
            .type(ProviderConfigProperty.MULTIVALUED_LIST_TYPE)
            .options(
                    IpAuthenticator.ACTION_LOG,
                    IpAuthenticator.ACTION_SEND_EMAIL
            )
            .defaultValue(IpAuthenticator.ACTION_SEND_EMAIL)
            .required(true)
            .add()
            .build();

    @Override
    public String getDisplayType() {
        return DISPLAY_TYPE;
    }

    @Override
    public String getReferenceCategory() {
        return null;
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
        return "Analyses the user's IP address using IPinfo Lite geolocation and performs actions when the condition matches.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new IpAuthenticator(session);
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
