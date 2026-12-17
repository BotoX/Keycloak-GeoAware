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
public class ImpossibleTravelConditionalAuthenticatorFactory extends ServerInfoAwareFactory
        implements ConditionalAuthenticatorFactory {

    public static final String PROVIDER_ID = PluginConstants.PLUGIN_NAME_LOWER_CASE + "-condition-impossible-travel";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property()
            .name(ImpossibleTravelConditionalAuthenticator.WINDOW_MINUTES_CONFIG_KEY)
            .label("Max lookback window (minutes, 0 = provider default)")
            .helpText("Maximum lookback window in minutes for distance/speed-based impossible travel detection. Leave 0 or empty to use the GeoAware network-intel provider default (24h / 1440 min).")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(String.valueOf(ImpossibleTravelConditionalAuthenticator.DEFAULT_WINDOW_MINUTES))
            .add()
            .property()
            .name(ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_VPN_CONFIG_KEY)
            .label("Also trigger on VPN")
            .helpText("Match this condition (e.g. to require step-up MFA) when the login comes from a detected commercial VPN endpoint.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .property()
            .name(ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_HOSTING_CONFIG_KEY)
            .label("Also trigger on Hosting/VPS")
            .helpText("Match this condition when the login belongs to a detected hosting/VPS/datacenter network.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .property()
            .name(ImpossibleTravelConditionalAuthenticator.TRIGGER_ON_RELAY_CONFIG_KEY)
            .label("Also trigger on Privacy Relays (iCloud / WARP)")
            .helpText("Match this condition when the login comes from Apple iCloud Private Relay or Cloudflare WARP.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .property()
            .name(ImpossibleTravelConditionalAuthenticator.NEGATE_CONFIG_KEY)
            .label("Negate output")
            .helpText("Apply a logical NOT to the condition result.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .build();

    @Override
    public ConditionalAuthenticator getSingleton() {
        return ImpossibleTravelConditionalAuthenticator.SINGLETON;
    }

    @Override
    public String getDisplayType() {
        return "Condition - " + PluginConstants.PLUGIN_NAME + " Impossible travel";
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
        return "Triggers when a rapid non-neighboring country jump (impossible travel) is detected for the authenticating user, with optional triggers for VPN or hosting/VPS networks.";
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
