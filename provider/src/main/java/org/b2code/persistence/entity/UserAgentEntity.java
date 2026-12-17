package org.b2code.persistence.entity;

import jakarta.persistence.*;
import lombok.*;
import org.keycloak.representations.account.DeviceRepresentation;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

@Getter
@Setter
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Entity
@NamedQueries({
        @NamedQuery(
                name = UserAgentEntity.Q_BY_HASH,
                query = "SELECT ua FROM UserAgentEntity ua WHERE ua.uaHash = :uaHash"
        ),
        @NamedQuery(
                name = UserAgentEntity.Q_CLEANUP_ORPHANS,
                query = "DELETE FROM UserAgentEntity ua WHERE NOT EXISTS (SELECT 1 FROM LoginRecordEntity r WHERE r.userAgent = ua)"
        )
})
@Table(
        name = "geoaware_user_agent",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_geoaware_user_agent_hash", columnNames = "UA_HASH")
        }
)
public class UserAgentEntity {

    public static final int USER_AGENT_MAX_LENGTH = 512;
    public static final int OS_MAX_LENGTH = 50;
    public static final int OS_VERSION_MAX_LENGTH = 20;
    public static final int BROWSER_MAX_LENGTH = 50;
    public static final int DEVICE_TYPE_MAX_LENGTH = 100;

    public static final String Q_BY_HASH = "geoaware_findUserAgentByHash";
    public static final String Q_CLEANUP_ORPHANS = "geoaware_cleanupOrphanUserAgents";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "ID", nullable = false)
    private Integer id;

    @Column(name = "UA_HASH", nullable = false, length = 32, columnDefinition = "BINARY(32)")
    private byte[] uaHash;

    @Column(name = "USER_AGENT", length = USER_AGENT_MAX_LENGTH)
    private String userAgent;

    @Column(name = "DEVICE_OS", length = OS_MAX_LENGTH)
    private String os;

    @Column(name = "DEVICE_OS_VERSION", length = OS_VERSION_MAX_LENGTH)
    private String osVersion;

    @Column(name = "DEVICE_BROWSER", length = BROWSER_MAX_LENGTH)
    private String browser;

    @Column(name = "DEVICE_TYPE", length = DEVICE_TYPE_MAX_LENGTH)
    private String deviceType;

    @Column(name = "DEVICE_IS_MOBILE")
    private Boolean mobile;

    public static UserAgentEntity from(String rawUserAgent, DeviceRepresentation device) {
        String normalizedUa = normalizeUserAgent(rawUserAgent);
        String os = device != null ? truncate(device.getOs(), OS_MAX_LENGTH) : null;
        String osVersion = device != null ? truncate(device.getOsVersion(), OS_VERSION_MAX_LENGTH) : null;
        String browser = device != null ? truncate(device.getBrowser(), BROWSER_MAX_LENGTH) : null;
        String deviceType = device != null ? truncate(device.getDevice(), DEVICE_TYPE_MAX_LENGTH) : null;
        Boolean isMobile = device != null ? device.isMobile() : null;

        byte[] hash = computeHash(normalizedUa, os, osVersion, browser, deviceType, isMobile);
        return UserAgentEntity.builder()
                .uaHash(hash)
                .userAgent(normalizedUa)
                .os(os)
                .osVersion(osVersion)
                .browser(browser)
                .deviceType(deviceType)
                .mobile(isMobile)
                .build();
    }

    public static String normalizeUserAgent(String rawUserAgent) {
        if (rawUserAgent == null) {
            return null;
        }
        String sanitized = stripControlCharacters(rawUserAgent).trim();
        if (sanitized.isEmpty()) {
            return null;
        }
        return truncate(sanitized, USER_AGENT_MAX_LENGTH);
    }

    private static String stripControlCharacters(String value) {
        StringBuilder sb = null;
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                if (sb == null) {
                    sb = new StringBuilder(len);
                    sb.append(value, 0, i);
                }
                if (c == '\t' || c == '\r' || c == '\n') {
                    sb.append(' ');
                }
            } else if (sb != null) {
                sb.append(c);
            }
        }
        return sb != null ? sb.toString() : value;
    }

    public static byte[] computeHash(String normalizedUa, String os, String osVersion, String browser, String deviceType, Boolean isMobile) {
        String input;
        if (normalizedUa != null) {
            input = normalizedUa;
        } else {
            input = String.join("\u0000",
                    "v1",
                    os != null ? os : "",
                    osVersion != null ? osVersion : "",
                    browser != null ? browser : "",
                    deviceType != null ? deviceType : "",
                    isMobile != null ? (isMobile ? "1" : "0") : ""
            );
        }
        return sha256(input);
    }

    public static byte[] sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    public static String truncate(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength);
    }
}
