package org.b2code.risk;

import org.b2code.persistence.entity.UserAgentEntity;
import org.keycloak.representations.account.DeviceRepresentation;

import java.util.Arrays;

/**
 * Lightweight device/User-Agent identity using the exact same canonical SHA-256 hash
 * stored in {@link UserAgentEntity#getUaHash()}, ensuring 1:1 parity between live
 * detection and historical backfill.
 */
public final class DeviceFingerprint {

    public static final DeviceFingerprint UNKNOWN = new DeviceFingerprint(null);

    private final byte[] uaHash;

    private DeviceFingerprint(byte[] uaHash) {
        this.uaHash = uaHash;
    }

    public static DeviceFingerprint from(String rawUserAgent, DeviceRepresentation device) {
        UserAgentEntity candidate = UserAgentEntity.from(rawUserAgent, device);
        if (candidate.getUserAgent() == null
                && candidate.getOs() == null
                && candidate.getOsVersion() == null
                && candidate.getBrowser() == null
                && candidate.getDeviceType() == null
                && candidate.getMobile() == null) {
            return UNKNOWN;
        }
        return new DeviceFingerprint(candidate.getUaHash());
    }

    public static DeviceFingerprint from(UserAgentEntity entity) {
        if (entity == null || entity.getUaHash() == null || entity.getUaHash().length == 0) {
            return UNKNOWN;
        }
        return new DeviceFingerprint(entity.getUaHash());
    }

    public boolean isKnown() {
        return uaHash != null && uaHash.length > 0;
    }

    public boolean matches(UserAgentEntity other) {
        if (!isKnown() || other == null || other.getUaHash() == null) {
            return false;
        }
        return Arrays.equals(this.uaHash, other.getUaHash());
    }

    public boolean matches(DeviceFingerprint other) {
        if (!isKnown() || other == null || !other.isKnown()) {
            return false;
        }
        return Arrays.equals(this.uaHash, other.uaHash);
    }
}
