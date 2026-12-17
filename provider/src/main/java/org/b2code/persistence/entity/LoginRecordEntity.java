package org.b2code.persistence.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.Immutable;

import java.time.Instant;

@Getter
@Setter
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Entity
@Immutable
@NamedQueries({
        @NamedQuery(
                name = LoginRecordEntity.Q_HAS_COUNTRY,
                query = "SELECT CASE WHEN EXISTS (SELECT 1 FROM LoginRecordEntity r WHERE r.userId = :userId AND r.countryCode = :countryCode) THEN true ELSE false END"
        ),
        @NamedQuery(
                name = LoginRecordEntity.Q_CLEANUP,
                query = "DELETE FROM LoginRecordEntity r WHERE r.time < :cutoffTime"
        )
})
@Table(
        name = "geoaware_login",
        indexes = {
                @Index(name = "idx_geoaware_login_user_time", columnList = "USER_ID,TIMESTAMP"),
                @Index(name = "idx_geoaware_login_user_country", columnList = "USER_ID,COUNTRY_CODE"),
                @Index(name = "idx_geoaware_login_time", columnList = "TIMESTAMP"),
                @Index(name = "idx_geoaware_login_risk_time", columnList = "RISK_FLAGS,TIMESTAMP"),
                @Index(name = "idx_geoaware_login_email_time", columnList = "EMAIL_SENT,TIMESTAMP"),
                @Index(name = "idx_geoaware_login_ip_time", columnList = "IP_ADDRESS,TIMESTAMP"),
                @Index(name = "idx_geoaware_login_country_time", columnList = "COUNTRY_CODE,TIMESTAMP"),
                @Index(name = "idx_geoaware_login_device_user", columnList = "DEVICE_ID,USER_ID")
        }
)
public class LoginRecordEntity {

    public static final String Q_HAS_COUNTRY = "geoaware_hasCountryBeenUsed";
    public static final String Q_CLEANUP = "geoaware_cleanupOldLogins";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "ID", nullable = false)
    private Long id;

    @Column(name = "USER_ID", nullable = false, length = 36)
    private String userId;

    @Column(name = "TIMESTAMP", nullable = false)
    private Instant time;

    @Column(name = "IP_ADDRESS", nullable = false, length = 45)
    private String ipAddress;

    @Column(name = "COUNTRY_CODE", length = 2, columnDefinition = "CHAR(2)")
    private String countryCode;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "ASN")
    private AsnEntity asn;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "USER_AGENT_ID")
    private UserAgentEntity userAgent;

    @Column(name = "EMAIL_SENT", nullable = false)
    private boolean emailSent;

    @Column(name = "RISK_FLAGS", nullable = false)
    private int riskFlags;

    @Column(name = "DEVICE_ID", length = 16, columnDefinition = "BINARY(16)")
    private byte[] deviceId;
}
