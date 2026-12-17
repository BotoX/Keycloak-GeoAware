package org.b2code.risk;

import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.keycloak.representations.account.DeviceRepresentation;

import java.util.Arrays;

/**
 * Browser/device identity combining an optional signed {@code GEOAWARE_DEVICE} cookie ID
 * with the canonical SHA-256 User-Agent hash stored in {@link UserAgentEntity#getUaHash()}.
 *
 * <p>Matching rules against a previous {@link LoginRecordEntity}:
 * <ul>
 *   <li>When the previous record carries a {@code DEVICE_ID}, matching uses the cookie ID
 *       exclusively (ignoring User-Agent equality so frozen Chrome UAs on two different devices
 *       never collide, while browser version upgrades on the same device continue to match).
 *       Shared/kiosk devices never match as personal devices.</li>
 *   <li>When the previous record has {@code DEVICE_ID = NULL} (pre-upgrade rows or non-browser
 *       grants), matching falls back cleanly to the canonical User-Agent hash.</li>
 * </ul>
 */
public final class DeviceFingerprint {

    public static final DeviceFingerprint UNKNOWN = new DeviceFingerprint(null, null, false);

    private final byte[] uaHash;
    private final byte[] deviceId;
    private final boolean sharedDevice;

    private DeviceFingerprint(byte[] uaHash, byte[] deviceId, boolean sharedDevice) {
        this.uaHash = uaHash;
        this.deviceId = (deviceId != null && deviceId.length == 16) ? deviceId.clone() : null;
        this.sharedDevice = sharedDevice;
    }

    public static DeviceFingerprint from(String rawUserAgent, DeviceRepresentation device) {
        return from(rawUserAgent, device, null, false);
    }

    public static DeviceFingerprint from(
            String rawUserAgent,
            DeviceRepresentation device,
            byte[] deviceId,
            boolean sharedDevice
    ) {
        UserAgentEntity candidate = UserAgentEntity.from(rawUserAgent, device);
        byte[] hash = (candidate.getUserAgent() == null
                && candidate.getOs() == null
                && candidate.getOsVersion() == null
                && candidate.getBrowser() == null
                && candidate.getDeviceType() == null
                && candidate.getMobile() == null)
                ? null
                : candidate.getUaHash();
        byte[] validDeviceId = (deviceId != null && deviceId.length == 16) ? deviceId : null;
        if (hash == null && validDeviceId == null) {
            return UNKNOWN;
        }
        return new DeviceFingerprint(hash, validDeviceId, sharedDevice);
    }

    public static DeviceFingerprint from(UserAgentEntity entity) {
        if (entity == null || entity.getUaHash() == null || entity.getUaHash().length == 0) {
            return UNKNOWN;
        }
        return new DeviceFingerprint(entity.getUaHash(), null, false);
    }

    public boolean isKnown() {
        return (uaHash != null && uaHash.length > 0) || deviceId != null;
    }

    public boolean hasPersonalDeviceId() {
        return deviceId != null && !sharedDevice;
    }

    public boolean isSharedDevice() {
        return sharedDevice;
    }

    public byte[] deviceId() {
        return deviceId != null ? deviceId.clone() : null;
    }

    public boolean matchesRecord(LoginRecordEntity prev) {
        if (prev == null) {
            return false;
        }
        byte[] prevDeviceId = prev.getDeviceId();
        if (prevDeviceId != null && prevDeviceId.length == 16) {
            if (sharedDevice || deviceId == null) {
                return false;
            }
            return Arrays.equals(this.deviceId, prevDeviceId);
        }
        return matches(prev.getUserAgent());
    }

    public boolean matchesCryptographically(LoginRecordEntity prev) {
        if (!hasPersonalDeviceId() || prev == null) {
            return false;
        }
        byte[] prevDeviceId = prev.getDeviceId();
        return prevDeviceId != null && prevDeviceId.length == 16 && Arrays.equals(this.deviceId, prevDeviceId);
    }

    public boolean matches(UserAgentEntity other) {
        if (uaHash == null || uaHash.length == 0 || other == null || other.getUaHash() == null) {
            return false;
        }
        return Arrays.equals(this.uaHash, other.getUaHash());
    }

    public boolean matches(DeviceFingerprint other) {
        if (other == null) {
            return false;
        }
        if (other.deviceId != null) {
            if (sharedDevice || other.sharedDevice || deviceId == null) {
                return false;
            }
            return Arrays.equals(this.deviceId, other.deviceId);
        }
        if (uaHash == null || uaHash.length == 0 || other.uaHash == null || other.uaHash.length == 0) {
            return false;
        }
        return Arrays.equals(this.uaHash, other.uaHash);
    }
}
