package org.b2code.persistence.repository;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.b2code.risk.RiskFlags;
import org.hibernate.jpa.AvailableHints;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.account.DeviceRepresentation;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

@JBossLog
public class JpaLoginRecordRepository implements LoginRecordRepository {

    static final int SMALL_USER_SCOPE_LIMIT = 500;
    static final int MAX_REALM_PROBE_BATCH_SIZE = 1000;
    static final int CLEANUP_BATCH_SIZE = 10_000;
    private static final char LIKE_ESCAPE_CHAR = '!';

    private final Supplier<EntityManager> entityManagerSupplier;
    private final int smallUserScopeLimit;

    public JpaLoginRecordRepository(KeycloakSession session) {
        this.entityManagerSupplier = () -> session.getProvider(JpaConnectionProvider.class).getEntityManager();
        this.smallUserScopeLimit = SMALL_USER_SCOPE_LIMIT;
    }

    // Package-private constructors for direct JPA/H2 unit testing
    JpaLoginRecordRepository(EntityManager entityManager) {
        this(entityManager, SMALL_USER_SCOPE_LIMIT);
    }

    JpaLoginRecordRepository(EntityManager entityManager, int smallUserScopeLimit) {
        this.entityManagerSupplier = () -> entityManager;
        this.smallUserScopeLimit = Math.max(0, smallUserScopeLimit);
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
            boolean emailSent,
            int riskFlags,
            byte[] deviceId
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

        byte[] normalizedDeviceId = (deviceId != null && deviceId.length == 16) ? deviceId.clone() : null;

        LoginRecordEntity record = LoginRecordEntity.builder()
                .userId(userId)
                .time(time != null ? time : Instant.ofEpochMilli(Time.currentTimeMillis()))
                .ipAddress(ipAddress)
                .countryCode(countryCode)
                .asn(asnEntity)
                .userAgent(uaEntity)
                .emailSent(emailSent)
                .riskFlags(Math.max(0, riskFlags))
                .deviceId(normalizedDeviceId)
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
    public boolean hasCleanCountryHistoryBefore(String userId, String countryCode, Instant beforeTime) {
        if (userId == null || userId.isBlank() || countryCode == null || countryCode.isBlank() || beforeTime == null) {
            return false;
        }
        Boolean result = em().createQuery(
                        "SELECT CASE WHEN EXISTS ("
                                + "SELECT 1 FROM LoginRecordEntity r "
                                + "WHERE r.userId = :userId "
                                + "AND r.countryCode = :countryCode "
                                + "AND r.time < :beforeTime "
                                + "AND r.riskFlags = 0"
                                + ") THEN true ELSE false END",
                        Boolean.class)
                .setParameter("userId", userId.trim())
                .setParameter("countryCode", countryCode.trim().toUpperCase(Locale.ROOT))
                .setParameter("beforeTime", beforeTime)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getSingleResult();
        return Boolean.TRUE.equals(result);
    }

    @Override
    public boolean hasCleanAsnHistoryBefore(String userId, Long asn, String countryCode, Instant beforeTime) {
        if (userId == null || userId.isBlank()
                || asn == null
                || countryCode == null || countryCode.isBlank()
                || beforeTime == null) {
            return false;
        }
        Boolean result = em().createQuery(
                        "SELECT CASE WHEN EXISTS ("
                                + "SELECT 1 FROM LoginRecordEntity r "
                                + "WHERE r.userId = :userId "
                                + "AND r.asn.asn = :asn "
                                + "AND r.countryCode = :countryCode "
                                + "AND r.time < :beforeTime "
                                + "AND r.riskFlags = 0"
                                + ") THEN true ELSE false END",
                        Boolean.class)
                .setParameter("userId", userId.trim())
                .setParameter("asn", asn)
                .setParameter("countryCode", countryCode.trim().toUpperCase(Locale.ROOT))
                .setParameter("beforeTime", beforeTime)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getSingleResult();
        return Boolean.TRUE.equals(result);
    }

    @Override
    public boolean hasCleanDeviceHistoryBefore(String userId, byte[] deviceId, Instant beforeTime) {
        if (userId == null || userId.isBlank() || deviceId == null || deviceId.length != 16) {
            return false;
        }
        String jpql = beforeTime != null
                ? "SELECT CASE WHEN EXISTS ("
                        + "SELECT 1 FROM LoginRecordEntity r "
                        + "WHERE r.deviceId = :deviceId "
                        + "AND r.userId = :userId "
                        + "AND r.time < :beforeTime "
                        + "AND r.riskFlags = 0"
                        + ") THEN true ELSE false END"
                : "SELECT CASE WHEN EXISTS ("
                        + "SELECT 1 FROM LoginRecordEntity r "
                        + "WHERE r.deviceId = :deviceId "
                        + "AND r.userId = :userId "
                        + "AND r.riskFlags = 0"
                        + ") THEN true ELSE false END";
        TypedQuery<Boolean> query = em().createQuery(jpql, Boolean.class)
                .setParameter("deviceId", deviceId)
                .setParameter("userId", userId.trim())
                .setHint(AvailableHints.HINT_READ_ONLY, true);
        if (beforeTime != null) {
            query.setParameter("beforeTime", beforeTime);
        }
        return Boolean.TRUE.equals(query.getSingleResult());
    }

    @Override
    public int countDistinctUsersForDevice(byte[] deviceId, int maxToCount) {
        if (deviceId == null || deviceId.length != 16 || maxToCount <= 0) {
            return 0;
        }
        List<String> users = em().createQuery(
                        "SELECT DISTINCT r.userId FROM LoginRecordEntity r WHERE r.deviceId = :deviceId",
                        String.class)
                .setParameter("deviceId", deviceId)
                .setMaxResults(maxToCount)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();
        return users.size();
    }

    @Override
    public List<LoginRecordEntity> findRecentLogins(String userId, Instant since, int maxResults) {
        if (userId == null || userId.isBlank() || since == null || maxResults <= 0) {
            return List.of();
        }
        return em().createQuery(
                        "SELECT r FROM LoginRecordEntity r LEFT JOIN FETCH r.asn LEFT JOIN FETCH r.userAgent "
                                + "WHERE r.userId = :userId AND r.time >= :since "
                                + "ORDER BY r.time DESC, r.id DESC",
                        LoginRecordEntity.class)
                .setParameter("userId", userId.trim())
                .setParameter("since", since)
                .setMaxResults(maxResults)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();
    }

    @Override
    public UserLoginSummary summarizeUser(String userId) {
        if (userId == null || userId.isBlank()) {
            return new UserLoginSummary(0L, 0L, 0L, 0L, 0L, 0L, List.of());
        }
        String trimmedUserId = userId.trim();
        List<Object[]> buckets = em().createQuery(
                        "SELECT r.riskFlags, r.emailSent, COUNT(r) "
                                + "FROM LoginRecordEntity r WHERE r.userId = :userId "
                                + "GROUP BY r.riskFlags, r.emailSent",
                        Object[].class)
                .setParameter("userId", trimmedUserId)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        long total = 0L;
        long emailSentCount = 0L;
        long impossibleTravelCount = 0L;
        long vpnCount = 0L;
        long hostingCount = 0L;
        long relayCount = 0L;

        for (Object[] row : buckets) {
            int flags = row[0] instanceof Number n ? n.intValue() : 0;
            boolean emailSent = Boolean.TRUE.equals(row[1]);
            long count = row[2] instanceof Number n ? n.longValue() : 0L;
            total += count;
            if (emailSent) {
                emailSentCount += count;
            }
            if (RiskFlags.hasFlag(flags, RiskFlags.IMPOSSIBLE_TRAVEL)) {
                impossibleTravelCount += count;
            }
            if (RiskFlags.hasFlag(flags, RiskFlags.VPN)) {
                vpnCount += count;
            }
            if (RiskFlags.hasFlag(flags, RiskFlags.HOSTING)) {
                hostingCount += count;
            }
            if (RiskFlags.hasFlag(flags, RiskFlags.RELAY)) {
                relayCount += count;
            }
        }

        List<String> countries = em().createQuery(
                        "SELECT r.countryCode FROM LoginRecordEntity r "
                                + "WHERE r.userId = :userId AND r.countryCode IS NOT NULL "
                                + "GROUP BY r.countryCode ORDER BY COUNT(r) DESC, r.countryCode ASC",
                        String.class)
                .setParameter("userId", trimmedUserId)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        return new UserLoginSummary(total, emailSentCount, impossibleTravelCount, vpnCount, hostingCount, relayCount, countries);
    }

    @Override
    public List<LoginRecordEntity> findFiltered(LoginRecordFilter filter, int firstResult, int maxResults) {
        return queryFiltered(filter, null, null, firstResult, maxResults);
    }

    @Override
    public List<LoginRecordEntity> findFilteredBatchAfter(
            LoginRecordFilter filter,
            Instant cursorTime,
            Long cursorId,
            int maxResults
    ) {
        return queryFiltered(filter, cursorTime, cursorId, 0, maxResults);
    }

    private List<LoginRecordEntity> queryFiltered(
            LoginRecordFilter filter,
            Instant cursorTime,
            Long cursorId,
            int firstResult,
            int maxResults
    ) {
        List<String> smallScopeUserIds = resolveSmallUserScopeIdsIfApplicable(filter);
        if (smallScopeUserIds != null && smallScopeUserIds.isEmpty()) {
            return List.of();
        }

        if (needsRealmUserJoin(filter, smallScopeUserIds)) {
            return queryFilteredWithRealmVerification(filter, cursorTime, cursorId, firstResult, maxResults);
        }

        return executeLoginRecordQuery(filter, smallScopeUserIds, cursorTime, cursorId, firstResult, maxResults);
    }

    private List<LoginRecordEntity> executeLoginRecordQuery(
            LoginRecordFilter filter,
            List<String> scopedUserIds,
            Instant cursorTime,
            Long cursorId,
            int firstResult,
            int maxResults
    ) {
        Map<String, Object> params = new HashMap<>();
        StringBuilder jpql = new StringBuilder(
                "SELECT r FROM LoginRecordEntity r LEFT JOIN FETCH r.asn a LEFT JOIN FETCH r.userAgent ua WHERE 1=1");
        appendFilters(jpql, params, filter, false, scopedUserIds);
        if (cursorTime != null && cursorId != null) {
            jpql.append(" AND (r.time < :cursorTime OR (r.time = :cursorTime AND r.id < :cursorId))");
            params.put("cursorTime", cursorTime);
            params.put("cursorId", cursorId);
        }
        jpql.append(" ORDER BY r.time DESC, r.id DESC");

        TypedQuery<LoginRecordEntity> query = em().createQuery(jpql.toString(), LoginRecordEntity.class);
        params.forEach(query::setParameter);

        if (firstResult > 0) {
            query.setFirstResult(firstResult);
        }
        if (maxResults > 0) {
            query.setMaxResults(maxResults);
        }
        query.setHint(AvailableHints.HINT_READ_ONLY, true);
        return query.getResultList();
    }

    /**
     * Drives newest-first directly from geoaware_login (without joining USER_ENTITY) so MariaDB/MySQL
     * always uses idx_geoaware_login_time (or the active login index) instead of driving from
     * USER_ENTITY.REALM_ID and filesorting millions of rows. Each fetched batch's distinct userIds
     * are verified against USER_ENTITY via primary-key IN lookup.
     */
    private List<LoginRecordEntity> queryFilteredWithRealmVerification(
            LoginRecordFilter filter,
            Instant cursorTime,
            Long cursorId,
            int firstResult,
            int maxResults
    ) {
        int targetOffset = Math.max(0, firstResult);
        int targetLimit = maxResults > 0 ? maxResults : Integer.MAX_VALUE;
        List<LoginRecordEntity> results = maxResults > 0 ? new ArrayList<>(maxResults) : new ArrayList<>();
        Set<String> matchedUserIds = new HashSet<>();
        Set<String> rejectedUserIds = new HashSet<>();

        Instant batchCursorTime = cursorTime;
        Long batchCursorId = cursorId;
        int skipped = 0;
        int prevBatchSize = 0;

        while (results.size() < targetLimit) {
            int remainingToSkip = targetOffset - skipped;
            int remainingToCollect = targetLimit == Integer.MAX_VALUE
                    ? MAX_REALM_PROBE_BATCH_SIZE
                    : targetLimit - results.size();
            int remainingNeeded = (int) Math.min(
                    MAX_REALM_PROBE_BATCH_SIZE,
                    Math.max(1L, (long) remainingToSkip + remainingToCollect));
            int batchSize = prevBatchSize == 0
                    ? remainingNeeded
                    : Math.min(MAX_REALM_PROBE_BATCH_SIZE, Math.max(remainingNeeded, prevBatchSize * 2));
            prevBatchSize = batchSize;

            List<LoginRecordEntity> candidates = executeLoginRecordQuery(
                    filter, null, batchCursorTime, batchCursorId, 0, batchSize);
            if (candidates.isEmpty()) {
                break;
            }

            verifyUsersInScope(candidates, filter, matchedUserIds, rejectedUserIds);

            for (LoginRecordEntity candidate : candidates) {
                if (!matchedUserIds.contains(candidate.getUserId())) {
                    continue;
                }
                if (skipped < targetOffset) {
                    skipped++;
                } else {
                    results.add(candidate);
                    if (results.size() >= targetLimit) {
                        break;
                    }
                }
            }

            if (candidates.size() < batchSize) {
                break;
            }
            LoginRecordEntity last = candidates.getLast();
            batchCursorTime = last.getTime();
            batchCursorId = last.getId();
        }

        return results;
    }

    private void verifyUsersInScope(
            List<LoginRecordEntity> candidates,
            LoginRecordFilter filter,
            Set<String> matchedUserIds,
            Set<String> rejectedUserIds
    ) {
        List<String> unknownUserIds = new ArrayList<>();
        Set<String> seenUnknown = new HashSet<>();
        for (LoginRecordEntity candidate : candidates) {
            String uid = candidate.getUserId();
            if (uid != null
                    && !matchedUserIds.contains(uid)
                    && !rejectedUserIds.contains(uid)
                    && seenUnknown.add(uid)) {
                unknownUserIds.add(uid);
            }
        }
        if (unknownUserIds.isEmpty()) {
            return;
        }

        String realmId = filter.realmId().trim();
        String fed = hasText(filter.federationId()) ? filter.federationId().trim() : null;
        boolean localOnly = LoginRecordFilter.LOCAL_FEDERATION.equals(fed);

        String jpql;
        if (fed == null) {
            jpql = "SELECT u.id FROM UserEntity u WHERE u.id IN :userIds AND u.realmId = :realmId";
        } else if (localOnly) {
            jpql = "SELECT u.id FROM UserEntity u WHERE u.id IN :userIds AND u.realmId = :realmId AND u.federationLink IS NULL";
        } else {
            jpql = "SELECT u.id FROM UserEntity u WHERE u.id IN :userIds AND u.realmId = :realmId AND u.federationLink = :federationId";
        }

        TypedQuery<String> query = em().createQuery(jpql, String.class)
                .setParameter("userIds", unknownUserIds)
                .setParameter("realmId", realmId)
                .setHint(AvailableHints.HINT_READ_ONLY, true);
        if (fed != null && !localOnly) {
            query.setParameter("federationId", fed);
        }

        List<String> matched = query.getResultList();
        matchedUserIds.addAll(matched);
        for (String uid : unknownUserIds) {
            if (!matchedUserIds.contains(uid)) {
                rejectedUserIds.add(uid);
            }
        }
    }

    @Override
    public long countFiltered(LoginRecordFilter filter) {
        List<String> smallScopeUserIds = resolveSmallUserScopeIdsIfApplicable(filter);
        if (smallScopeUserIds != null && smallScopeUserIds.isEmpty()) {
            return 0L;
        }

        Map<String, Object> params = new HashMap<>();
        boolean joinRealmUser = needsRealmUserJoin(filter, smallScopeUserIds);
        boolean joinAsn = filter != null && (filter.asn() != null || hasText(filter.search()));
        boolean joinUa = filter != null && hasText(filter.search());

        StringBuilder jpql = new StringBuilder("SELECT COUNT(r) FROM LoginRecordEntity r");
        if (joinRealmUser) {
            jpql.append(" INNER JOIN UserEntity u ON u.id = r.userId");
        }
        if (joinAsn) {
            jpql.append(" LEFT JOIN r.asn a");
        }
        if (joinUa) {
            jpql.append(" LEFT JOIN r.userAgent ua");
        }
        jpql.append(" WHERE 1=1");
        appendFilters(jpql, params, filter, joinRealmUser, smallScopeUserIds);

        TypedQuery<Long> query = em().createQuery(jpql.toString(), Long.class);
        params.forEach(query::setParameter);
        query.setHint(AvailableHints.HINT_READ_ONLY, true);
        Long count = query.getSingleResult();
        return count != null ? count : 0L;
    }

    /**
     * Hybrid strategy for fast realm and federation filtering without altering Keycloak's USER_ENTITY indexes:
     * when no selective index filter is set on geoaware_login, probe USER_ENTITY (LIMIT 501).
     * Small realms (e.g. master) and small federations (e.g. Service Accounts, Local) resolve to an exact
     * IN (:userIds) list that seeks idx_geoaware_login_user_time directly; large scopes (&gt;500 users) return null
     * and drive newest-first from geoaware_login with PK-based USER_ENTITY batch verification.
     */
    private List<String> resolveSmallUserScopeIdsIfApplicable(LoginRecordFilter filter) {
        if (smallUserScopeLimit <= 0 || filter == null || hasText(filter.userId()) || !hasText(filter.realmId())) {
            return null;
        }
        if (hasSelectiveLoginIndexFilter(filter)) {
            return null;
        }
        String realmId = filter.realmId().trim();
        String fed = hasText(filter.federationId()) ? filter.federationId().trim() : null;
        boolean localOnly = LoginRecordFilter.LOCAL_FEDERATION.equals(fed);

        String jpql;
        if (fed == null) {
            jpql = "SELECT u.id FROM UserEntity u WHERE u.realmId = :realmId";
        } else if (localOnly) {
            jpql = "SELECT u.id FROM UserEntity u WHERE u.realmId = :realmId AND u.federationLink IS NULL";
        } else {
            jpql = "SELECT u.id FROM UserEntity u WHERE u.realmId = :realmId AND u.federationLink = :federationId";
        }

        TypedQuery<String> query = em().createQuery(jpql, String.class)
                .setParameter("realmId", realmId)
                .setMaxResults(smallUserScopeLimit + 1)
                .setHint(AvailableHints.HINT_READ_ONLY, true);
        if (fed != null && !localOnly) {
            query.setParameter("federationId", fed);
        }
        List<String> ids = query.getResultList();
        return ids.size() <= smallUserScopeLimit ? ids : null;
    }

    private static boolean hasSelectiveLoginIndexFilter(LoginRecordFilter filter) {
        return hasText(filter.ipAddress())
                || hasText(filter.countryCode())
                || filter.asn() != null
                || filter.emailSent() != null
                || (filter.riskFlagMask() != null && filter.riskFlagMask() > 0)
                || (filter.deviceId() != null && filter.deviceId().length == 16);
    }

    private static boolean needsRealmUserJoin(LoginRecordFilter filter, List<String> smallFederationUserIds) {
        if (filter == null || hasText(filter.userId())) {
            return false;
        }
        if (smallFederationUserIds != null) {
            return false;
        }
        return hasText(filter.realmId());
    }

    private void appendFilters(
            StringBuilder jpql,
            Map<String, Object> params,
            LoginRecordFilter filter,
            boolean joinRealmUser,
            List<String> smallFederationUserIds
    ) {
        if (filter == null) {
            return;
        }
        if (hasText(filter.userId())) {
            jpql.append(" AND r.userId = :userId");
            params.put("userId", filter.userId().trim());
        } else if (smallFederationUserIds != null) {
            jpql.append(" AND r.userId IN :federationUserIds");
            params.put("federationUserIds", smallFederationUserIds);
        } else if (joinRealmUser) {
            jpql.append(" AND u.realmId = :realmId");
            params.put("realmId", filter.realmId().trim());
            if (hasText(filter.federationId())) {
                String fed = filter.federationId().trim();
                if (LoginRecordFilter.LOCAL_FEDERATION.equals(fed)) {
                    jpql.append(" AND u.federationLink IS NULL");
                } else {
                    jpql.append(" AND u.federationLink = :federationId");
                    params.put("federationId", fed);
                }
            }
        }
        if (hasText(filter.ipAddress())) {
            jpql.append(" AND r.ipAddress LIKE :ipPrefix ESCAPE '").append(LIKE_ESCAPE_CHAR).append("'");
            params.put("ipPrefix", escapeLikeLiteral(filter.ipAddress().trim()) + "%");
        }
        if (hasText(filter.countryCode())) {
            jpql.append(" AND r.countryCode = :countryCode");
            params.put("countryCode", filter.countryCode().trim().toUpperCase(Locale.ROOT));
        }
        if (hasText(filter.excludeCountryCode())) {
            jpql.append(" AND r.countryCode IS NOT NULL AND r.countryCode <> :excludeCountryCode");
            params.put("excludeCountryCode", filter.excludeCountryCode().trim().toUpperCase(Locale.ROOT));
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
            String esc = " ESCAPE '" + LIKE_ESCAPE_CHAR + "'";
            jpql.append(" AND (LOWER(a.asName) LIKE :search").append(esc)
                    .append(" OR LOWER(a.asDomain) LIKE :search").append(esc)
                    .append(" OR LOWER(ua.userAgent) LIKE :search").append(esc)
                    .append(" OR LOWER(ua.browser) LIKE :search").append(esc)
                    .append(" OR LOWER(ua.os) LIKE :search").append(esc)
                    .append(" OR LOWER(ua.deviceType) LIKE :search").append(esc)
                    .append(")");
            params.put("search", "%" + escapeLikeLiteral(filter.search().trim().toLowerCase(Locale.ROOT)) + "%");
        }
        if (filter.emailSent() != null) {
            jpql.append(" AND r.emailSent = :emailSent");
            params.put("emailSent", filter.emailSent());
        }
        if (filter.riskFlagMask() != null && filter.riskFlagMask() > 0) {
            if ((filter.riskFlagMask() & RiskFlags.ALL_KNOWN_MASK) == RiskFlags.ALL_KNOWN_MASK) {
                jpql.append(" AND r.riskFlags > 0");
            } else {
                List<Integer> matchingValues = RiskFlags.matchingValuesForAnyBit(filter.riskFlagMask());
                if (!matchingValues.isEmpty()) {
                    jpql.append(" AND r.riskFlags IN :riskFlagValues");
                    params.put("riskFlagValues", matchingValues);
                }
            }
        }
        if (filter.deviceId() != null && filter.deviceId().length == 16) {
            jpql.append(" AND r.deviceId = :deviceId");
            params.put("deviceId", filter.deviceId());
        }
    }

    @Override
    public long cleanupOldRecords(int hoursToKeep, boolean pruneOrphans) {
        if (hoursToKeep < 0) {
            return 0;
        }
        Instant cutoffTime = Instant.ofEpochSecond(Time.currentTime())
                .minus(Duration.ofHours(hoursToKeep));
        // Delete expired rows in a bounded batch so a large backlog never locks the table or exhausts undo logs
        List<Long> expiredIds = em().createQuery(
                        "SELECT r.id FROM LoginRecordEntity r WHERE r.time < :cutoffTime ORDER BY r.time ASC",
                        Long.class)
                .setParameter("cutoffTime", cutoffTime)
                .setMaxResults(CLEANUP_BATCH_SIZE)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        int deletedLogins = 0;
        if (!expiredIds.isEmpty()) {
            deletedLogins = em().createQuery("DELETE FROM LoginRecordEntity r WHERE r.id IN :ids")
                    .setParameter("ids", expiredIds)
                    .executeUpdate();
        }

        if (pruneOrphans) {
            int deletedUas = em().createNamedQuery(UserAgentEntity.Q_CLEANUP_ORPHANS).executeUpdate();
            int deletedAsns = em().createNamedQuery(AsnEntity.Q_CLEANUP_ORPHANS).executeUpdate();
            if (deletedLogins > 0 || deletedUas > 0 || deletedAsns > 0) {
                log.debugf("Cleanup deleted %d login(s), %d orphan user-agent(s), %d orphan ASN(s)",
                        deletedLogins, deletedUas, deletedAsns);
            }
        } else if (deletedLogins > 0) {
            log.debugf("Cleanup deleted %d expired login record(s) (batch cap=%d)", deletedLogins, CLEANUP_BATCH_SIZE);
        }
        return deletedLogins;
    }

    static String escapeLikeLiteral(String value) {
        StringBuilder sb = new StringBuilder(value.length() + 4);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == LIKE_ESCAPE_CHAR || c == '%' || c == '_') {
                sb.append(LIKE_ESCAPE_CHAR);
            }
            sb.append(c);
        }
        return sb.toString();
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
