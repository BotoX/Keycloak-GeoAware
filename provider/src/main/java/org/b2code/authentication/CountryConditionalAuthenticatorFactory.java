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
public class CountryConditionalAuthenticatorFactory extends ServerInfoAwareFactory
        implements ConditionalAuthenticatorFactory {

    public static final String PROVIDER_ID = PluginConstants.PLUGIN_NAME_LOWER_CASE + "-condition-country";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property()
            .name(CountryConditionalAuthenticator.ALLOWED_COUNTRIES_CONFIG_KEY)
            .label("Allowed countries (ISO alpha-2)")
            .helpText("Comma-separated ISO-3166-1 alpha-2 country codes (e.g. AT,DE,CH,SI,IT,HU,SK,CZ). Condition matches when the login country is NOT in this list.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(CountryConditionalAuthenticator.DEFAULT_ALLOWED_COUNTRIES)
            .add()
            .property()
            .name(CountryConditionalAuthenticator.IGNORE_TRUSTED_CONFIG_KEY)
            .label("Ignore trusted / campus networks")
            .helpText("Do not match logins originating from private IPs or configured trusted CIDRs/ASNs.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.TRUE.toString())
            .add()
            .property()
            .name(CountryConditionalAuthenticator.IGNORE_RELAYS_CONFIG_KEY)
            .label("Ignore privacy relays (iCloud / WARP)")
            .helpText("Do not match logins originating from Apple iCloud Private Relay or Cloudflare WARP. Disabled by default so attackers cannot bypass country-based step-up MFA via free WARP.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .property()
            .name(CountryConditionalAuthenticator.MATCH_UNKNOWN_COUNTRY_CONFIG_KEY)
            .label("Match when country is unknown")
            .helpText("If enabled (recommended, fail-closed), triggers when GeoIP cannot resolve a country for a non-trusted public IP address.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.TRUE.toString())
            .add()
            .property()
            .name(CountryConditionalAuthenticator.NEGATE_CONFIG_KEY)
            .label("Negate output")
            .helpText("Apply a logical NOT to the condition result (matches listed countries instead).")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue(Boolean.FALSE.toString())
            .add()
            .build();

    @Override
    public ConditionalAuthenticator getSingleton() {
        return CountryConditionalAuthenticator.SINGLETON;
    }

    @Override
    public String getDisplayType() {
        return "Condition - " + PluginConstants.PLUGIN_NAME + " Country not in allowed list";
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
        return "Triggers when the client IP resolves to a country outside the configured allowed-country list (ideal for step-up MFA).";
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
