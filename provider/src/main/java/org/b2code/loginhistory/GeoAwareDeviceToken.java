package org.b2code.loginhistory;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.keycloak.TokenCategory;
import org.keycloak.common.util.Time;
import org.keycloak.representations.JsonWebToken;

/**
 * Compact internal JWT stored in the {@code GEOAWARE_DEVICE} HttpOnly cookie.
 * Signed and verified using Keycloak's realm internal token key ({@link TokenCategory#INTERNAL}).
 *
 * <p>Purely a browser-continuity signal for GeoAware risk detection; never grants authentication
 * or bypasses MFA.
 */
public class GeoAwareDeviceToken extends JsonWebToken {

    public static final String TOKEN_TYPE = "GEOAWARE_DEVICE";

    @JsonProperty("did")
    private String deviceId;

    public GeoAwareDeviceToken() {
        // Required for Jackson deserialization
    }

    public GeoAwareDeviceToken(String deviceId, long expSeconds) {
        this.deviceId = deviceId;
        type(TOKEN_TYPE);
        iat((long) Time.currentTime());
        exp(expSeconds);
    }

    public String getDeviceId() {
        return deviceId;
    }

    public void setDeviceId(String deviceId) {
        this.deviceId = deviceId;
    }

    @Override
    public TokenCategory getCategory() {
        return TokenCategory.INTERNAL;
    }
}
