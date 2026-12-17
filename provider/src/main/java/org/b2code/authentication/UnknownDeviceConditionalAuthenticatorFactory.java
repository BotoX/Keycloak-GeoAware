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
public class UnknownDeviceConditionalAuthenticatorFactory extends ServerInfoAwareFactory
        implements ConditionalAuthenticatorFactory {

    public static final String PROVIDER_ID = PluginConstants.PLUGIN_NAME_LOWER_CASE + "-condition-unknown-device";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property()
            .name(UnknownDeviceConditionalAuthenticator.MIN_AGE_HOURS_CONFIG_KEY)
            .label("Minimum device history age (hours, 0 = any prior clean login)")
            .helpText("Require at least one clean (risk_flags = 0) login from this browser older than this many hours to consider the device known. Shared/kiosk devices always evaluate as unknown.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(String.valueOf(UnknownDeviceConditionalAuthenticator.DEFAULT_MIN_AGE_HOURS))
            .add()
            .property()
            .name(UnknownDeviceConditionalAuthenticator.NEGATE_CONFIG_KEY)
            .label("Negate output")
            .helpText("Apply a logical NOT to the condition result (match when the browser IS a known personal device).")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .build();

    @Override
    public ConditionalAuthenticator getSingleton() {
        return UnknownDeviceConditionalAuthenticator.SINGLETON;
    }

    @Override
    public String getDisplayType() {
        return "Condition - " + PluginConstants.PLUGIN_NAME + " Unknown device";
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
        return "Matches when the browser does not present a valid, non-shared GEOAWARE_DEVICE cookie with prior clean login history for the user. Never bypasses MFA on its own; use for adaptive step-up MFA or notifications.";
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
