package org.b2code.persistence.repository;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.hibernate.jpa.AvailableHints;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.account.DeviceRepresentation;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

@JBossLog
public class JpaLoginRecordRepository implements LoginRecordRepository {

    private final Supplier<EntityManager> entityManagerSupplier;

    public JpaLoginRecordRepository(KeycloakSession session) {
        this.entityManagerSupplier = () -> session.getProvider(JpaConnectionProvider.class).getEntityManager();
    }

    // Package-private constructor for direct JPA/H2 unit testing
    JpaLoginRecordRepository(EntityManager entityManager) {
        this.entityManagerSupplier = () -> entityManager;
    }

    private EntityManager em() {
        return entityManagerSupplier.get();
    }

    @Override
    public LoginRecordEntity recordLogin(
            String userId,
            Instant time,
            GeoIpInfo geoIpInfo,
            DeviceRepresentation device,
            String rawUserAgent,
            boolean emailSent
    ) {
        AsnEntity asnEntity = geoIpInfo != null && geoIpInfo.asn() != null
                ? resolveOrCreateAsn(geoIpInfo.asn(), geoIpInfo.asDomain(), geoIpInfo.asName())
                : null;

        UserAgentEntity uaEntity = resolveOrCreateUserAgent(rawUserAgent, device);

        String countryCode = geoIpInfo != null && geoIpInfo.countryCode() != null && !geoIpInfo.countryCode().isBlank()
                ? UserAgentEntity.truncate(geoIpInfo.countryCode().trim().toUpperCase(Locale.ROOT), 2)
                : null;

        String ipAddress = geoIpInfo != null && geoIpInfo.ip() != null
                ? UserAgentEntity.truncate(geoIpInfo.ip(), 45)
                : "";

        LoginRecordEntity record = LoginRecordEntity.builder()
                .userId(userId)
                .time(time != null ? time : Instant.ofEpochMilli(Time.currentTimeMillis()))
                .ipAddress(ipAddress)
                .countryCode(countryCode)
                .asn(asnEntity)
                .userAgent(uaEntity)
                .emailSent(emailSent)
                .build();

        em().persist(record);
        return record;
    }

    private AsnEntity resolveOrCreateAsn(Long asn, String asDomain, String asName) {
        String domain = UserAgentEntity.truncate(blankToNull(asDomain), AsnEntity.AS_DOMAIN_MAX_LENGTH);
        String name = UserAgentEntity.truncate(blankToNull(asName), AsnEntity.AS_NAME_MAX_LENGTH);

        AsnEntity existing = em().find(AsnEntity.class, asn);
        if (existing != null) {
            updateAsnMetadataIfChanged(existing, domain, name);
            return existing;
        }

        AsnEntity created = AsnEntity.builder()
                .asn(asn)
                .asDomain(domain)
                .asName(name)
                .build();
        em().persist(created);
        em().flush();
        return created;
    }

    private void updateAsnMetadataIfChanged(AsnEntity existing, String domain, String name) {
        if (domain != null && !Objects.equals(existing.getAsDomain(), domain)) {
            existing.setAsDomain(domain);
        }
        if (name != null && !Objects.equals(existing.getAsName(), name)) {
            existing.setAsName(name);
        }
    }

    private UserAgentEntity resolveOrCreateUserAgent(String rawUserAgent, DeviceRepresentation device) {
        UserAgentEntity candidate = UserAgentEntity.from(rawUserAgent, device);
        if (candidate.getUserAgent() == null
                && candidate.getOs() == null
                && candidate.getOsVersion() == null
                && candidate.getBrowser() == null
                && candidate.getDeviceType() == null
                && candidate.getMobile() == null) {
            return null;
        }

        UserAgentEntity existing = findUserAgentByHash(em(), candidate.getUaHash());
        if (existing != null) {
            return existing;
        }

        em().persist(candidate);
        em().flush();
        return candidate;
    }

    private UserAgentEntity findUserAgentByHash(EntityManager entityManager, byte[] hash) {
        List<UserAgentEntity> results = entityManager
                .createNamedQuery(UserAgentEntity.Q_BY_HASH, UserAgentEntity.class)
                .setParameter("uaHash", hash)
                .setMaxResults(1)
                .getResultList();
        return results.isEmpty() ? null : results.getFirst();
    }

    @Override
    public boolean hasCountryBeenUsed(String userId, String countryCode) {
        if (userId == null || countryCode == null || countryCode.isBlank()) {
            return false;
        }
        Boolean result = em()
                .createNamedQuery(LoginRecordEntity.Q_HAS_COUNTRY, Boolean.class)
                .setParameter("userId", userId)
                .setParameter("countryCode", countryCode.trim().toUpperCase(Locale.ROOT))
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getSingleResult();
        return Boolean.TRUE.equals(result);
    }

    @Override
    public List<LoginRecordEntity> findFiltered(LoginRecordFilter filter, int firstResult, int maxResults) {
        Map<String, Object> params = new HashMap<>();
        StringBuilder jpql = new StringBuilder(
                "SELECT r FROM LoginRecordEntity r LEFT JOIN FETCH r.asn a LEFT JOIN FETCH r.userAgent ua WHERE 1=1"
        );
        appendFilters(jpql, params, filter);
        jpql.append(" ORDER BY r.time DESC, r.id DESC");

        TypedQuery<LoginRecordEntity> query = em().createQuery(jpql.toString(), LoginRecordEntity.class);
        params.forEach(query::setParameter);

        if (firstResult >= 0) {
            query.setFirstResult(firstResult);
        }
        if (maxResults > 0) {
            query.setMaxResults(maxResults);
        }
        query.setHint(AvailableHints.HINT_READ_ONLY, true);
        return query.getResultList();
    }

    @Override
    public long countFiltered(LoginRecordFilter filter) {
        Map<String, Object> params = new HashMap<>();
        StringBuilder jpql = new StringBuilder(
                "SELECT COUNT(r) FROM LoginRecordEntity r LEFT JOIN r.asn a LEFT JOIN r.userAgent ua WHERE 1=1"
        );
        appendFilters(jpql, params, filter);

        TypedQuery<Long> query = em().createQuery(jpql.toString(), Long.class);
        params.forEach(query::setParameter);
        query.setHint(AvailableHints.HINT_READ_ONLY, true);
        Long count = query.getSingleResult();
        return count != null ? count : 0L;
    }

    private void appendFilters(StringBuilder jpql, Map<String, Object> params, LoginRecordFilter filter) {
        if (filter == null) {
            return;
        }
        if (hasText(filter.userId())) {
            jpql.append(" AND r.userId = :userId");
            params.put("userId", filter.userId().trim());
        } else if (hasText(filter.realmId())) {
            jpql.append(" AND r.userId IN (SELECT u.id FROM UserEntity u WHERE u.realmId = :realmId)");
            params.put("realmId", filter.realmId().trim());
        }
        if (hasText(filter.ipAddress())) {
            jpql.append(" AND r.ipAddress LIKE :ipPrefix");
            params.put("ipPrefix", filter.ipAddress().trim() + "%");
        }
        if (hasText(filter.countryCode())) {
            jpql.append(" AND r.countryCode = :countryCode");
            params.put("countryCode", filter.countryCode().trim().toUpperCase(Locale.ROOT));
        }
        if (filter.asn() != null) {
            jpql.append(" AND a.asn = :asn");
            params.put("asn", filter.asn());
        }
        if (filter.dateFrom() != null) {
            jpql.append(" AND r.time >= :dateFrom");
            params.put("dateFrom", filter.dateFrom());
        }
        if (filter.dateTo() != null) {
            jpql.append(" AND r.time <= :dateTo");
            params.put("dateTo", filter.dateTo());
        }
        if (hasText(filter.search())) {
            jpql.append(" AND (LOWER(a.asName) LIKE :search")
                    .append(" OR LOWER(a.asDomain) LIKE :search")
                    .append(" OR LOWER(ua.userAgent) LIKE :search")
                    .append(" OR LOWER(ua.browser) LIKE :search")
                    .append(" OR LOWER(ua.os) LIKE :search")
                    .append(" OR LOWER(ua.deviceType) LIKE :search)");
            params.put("search", "%" + filter.search().trim().toLowerCase(Locale.ROOT) + "%");
        }
        if (filter.emailSent() != null) {
            jpql.append(" AND r.emailSent = :emailSent");
            params.put("emailSent", filter.emailSent());
        }
    }

    @Override
    public long cleanupOldRecords(int hoursToKeep) {
        if (hoursToKeep < 0) {
            return 0;
        }
        Instant cutoffTime = Instant.ofEpochSecond(Time.currentTime())
                .minus(Duration.ofHours(hoursToKeep));
        int deletedLogins = em().createNamedQuery(LoginRecordEntity.Q_CLEANUP)
                .setParameter("cutoffTime", cutoffTime)
                .executeUpdate();

        if (deletedLogins > 0) {
            int deletedUas = em().createNamedQuery(UserAgentEntity.Q_CLEANUP_ORPHANS).executeUpdate();
            int deletedAsns = em().createNamedQuery(AsnEntity.Q_CLEANUP_ORPHANS).executeUpdate();
            log.debugf("Cleanup deleted %d login(s), %d orphan user-agent(s), %d orphan ASN(s)",
                    deletedLogins, deletedUas, deletedAsns);
        }
        return deletedLogins;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String blankToNull(String value) {
        return hasText(value) ? value.trim() : null;
    }

    @Override
    public void close() {
        // NOOP
    }
}
