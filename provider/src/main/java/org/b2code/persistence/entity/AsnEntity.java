package org.b2code.persistence.entity;

import jakarta.persistence.*;
import lombok.*;

import java.util.Locale;

@Getter
@Setter
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Entity
@NamedQueries({
        @NamedQuery(
                name = AsnEntity.Q_CLEANUP_ORPHANS,
                query = "DELETE FROM AsnEntity a WHERE NOT EXISTS (SELECT 1 FROM LoginRecordEntity r WHERE r.asn = a)"
        )
})
@Table(name = "geoaware_asn")
public class AsnEntity {

    public static final int AS_DOMAIN_MAX_LENGTH = 100;
    public static final int AS_NAME_MAX_LENGTH = 100;
    public static final long MAX_UINT32 = 0xFFFFFFFFL;

    public static final String Q_CLEANUP_ORPHANS = "geoaware_cleanupOrphanAsns";

    @Id
    @Column(name = "ASN", nullable = false)
    private Long asn;

    @Column(name = "AS_DOMAIN", length = AS_DOMAIN_MAX_LENGTH)
    private String asDomain;

    @Column(name = "AS_NAME", length = AS_NAME_MAX_LENGTH)
    private String asName;

    public static Long parseAsn(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim().toUpperCase(Locale.ROOT);
        if (trimmed.isEmpty()) {
            return null;
        }
        if (trimmed.startsWith("AS")) {
            trimmed = trimmed.substring(2);
        }
        try {
            long value = Long.parseLong(trimmed);
            if (value < 0 || value > MAX_UINT32) {
                return null;
            }
            return value;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static String formatAsn(Long asn) {
        return asn != null ? "AS" + asn : null;
    }
}
