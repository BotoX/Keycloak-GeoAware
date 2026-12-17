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
    public static final String DISPLAY_TYPE = PluginConstants.PLUGIN_NAME + " Action";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property()
            .name(IpAuthenticator.ACTION_CONFIG_KEY)
            .label("Action")
            .helpText("Actions executed when this step is reached inside a conditional flow.")
            .type(ProviderConfigProperty.MULTIVALUED_LIST_TYPE)
            .options(
                    IpAuthenticator.ACTION_LOG,
                    IpAuthenticator.ACTION_SEND_EMAIL
            )
            .defaultValue(IpAuthenticator.ACTION_SEND_EMAIL)
            .required(true)
            .add()
            .property()
            .name(IpAuthenticator.LOG_LABEL_CONFIG_KEY)
            .label("Log label")
            .helpText("Optional condition/reason label written to server logs and audit events when Log is enabled (defaults to the execution config alias).")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue("")
            .add()
            .property()
            .name(IpAuthenticator.EMAIL_TEMPLATE_CONFIG_KEY)
            .label("Email template")
            .helpText("Optional FreeMarker template filename in the email theme (defaults to login-from-new-ip.ftl).")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue("")
            .add()
            .property()
            .name(IpAuthenticator.EMAIL_SUBJECT_KEY_CONFIG_KEY)
            .label("Email subject key")
            .helpText("Optional message bundle key for the email subject (defaults to loginFromNewIpSubject).")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue("")
            .add()
            .property()
            .name(IpAuthenticator.EMAIL_COOLDOWN_MINUTES_CONFIG_KEY)
            .label("Email cooldown (minutes)")
            .helpText("Suppress duplicate alert emails for the same user from the same IP address (or the same browser cookie in the same country) within this many minutes. Set to 0 to disable.")
            .type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(String.valueOf(IpAuthenticator.DEFAULT_EMAIL_COOLDOWN_MINUTES))
            .add()
            .property()
            .name(IpAuthenticator.RECORD_PRE_MFA_ATTEMPT_CONFIG_KEY)
            .label("Record pre-MFA alert attempt")
            .helpText("Record a PRE_MFA_ATTEMPT row in GeoAware when an alert email is sent and the flow pauses for MFA or fails downstream. Skipped if login completes in the same request, replaced by the final login row if MFA succeeds, and preserved if MFA fails or is abandoned so the alert stays auditable and enforces the email cooldown.")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue("true")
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
        return "Executes GeoAware actions (logging and/or alert email) when reached inside a conditional authentication flow.";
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
