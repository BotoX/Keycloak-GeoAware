package org.b2code.persistence.repository;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.loginhistory.DeviceCookieHelper;
import org.b2code.loginhistory.SharedDevicePolicy;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.b2code.risk.RiskFlags;
import org.hibernate.jpa.AvailableHints;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.account.DeviceRepresentation;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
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
    public boolean hasRecentAlertEmail(
            String userId,
            String ipAddress,
            byte[] deviceId,
            String countryCode,
            Instant since
    ) {
        if (userId == null || userId.isBlank() || since == null) {
            return false;
        }
        String trimmedUserId = userId.trim();
        String trimmedIp = ipAddress != null && !ipAddress.isBlank() ? ipAddress.trim() : null;
        boolean hasDevice = deviceId != null && deviceId.length == 16;
        String normalizedCountry = countryCode != null && !countryCode.isBlank()
                ? countryCode.trim().toUpperCase(Locale.ROOT)
                : null;
        if (trimmedIp == null && !hasDevice) {
            return false;
        }

        StringBuilder jpql = new StringBuilder(
                "SELECT CASE WHEN EXISTS ("
                        + "SELECT 1 FROM LoginRecordEntity r "
                        + "WHERE r.userId = :userId "
                        + "AND r.emailSent = true "
                        + "AND r.time >= :since AND (");
        boolean addedCondition = false;
        if (trimmedIp != null) {
            jpql.append("r.ipAddress = :ipAddress");
            addedCondition = true;
        }
        if (hasDevice) {
            if (addedCondition) {
                jpql.append(" OR ");
            }
            if (normalizedCountry != null) {
                jpql.append("(r.deviceId = :deviceId AND r.countryCode = :countryCode)");
            } else {
                jpql.append("r.deviceId = :deviceId");
            }
        }
        jpql.append(")) THEN true ELSE false END");

        TypedQuery<Boolean> query = em().createQuery(jpql.toString(), Boolean.class)
                .setParameter("userId", trimmedUserId)
                .setParameter("since", since)
                .setHint(AvailableHints.HINT_READ_ONLY, true);
        if (trimmedIp != null) {
            query.setParameter("ipAddress", trimmedIp);
        }
        if (hasDevice) {
            query.setParameter("deviceId", deviceId);
            if (normalizedCountry != null) {
                query.setParameter("countryCode", normalizedCountry);
            }
        }
        return Boolean.TRUE.equals(query.getSingleResult());
    }

    @Override
    public boolean deletePreMfaRecordById(Long recordId, String userId) {
        if (recordId == null || userId == null || userId.isBlank()) {
            return false;
        }
        List<Integer> preMfaValues = RiskFlags.matchingValuesForAnyBit(RiskFlags.PRE_MFA_ATTEMPT);
        int deleted = em().createNativeQuery(
                        "DELETE FROM geoaware_login WHERE ID = :id AND USER_ID = :userId AND RISK_FLAGS IN (:preMfaValues)")
                .setParameter("id", recordId)
                .setParameter("userId", userId.trim())
                .setParameter("preMfaValues", preMfaValues)
                .executeUpdate();
        return deleted > 0;
    }

    @Override
    public int deletePreMfaAttempt(String userId, Instant time, String ipAddress) {
        if (userId == null || userId.isBlank() || time == null) {
            return 0;
        }
        List<Integer> preMfaValues = RiskFlags.matchingValuesForAnyBit(RiskFlags.PRE_MFA_ATTEMPT);
        String trimmedIp = ipAddress != null && !ipAddress.isBlank() ? ipAddress.trim() : null;
        StringBuilder jpql = new StringBuilder(
                "DELETE FROM LoginRecordEntity r "
                        + "WHERE r.userId = :userId "
                        + "AND r.time = :time "
                        + "AND r.riskFlags IN (:preMfaValues)");
        if (trimmedIp != null) {
            jpql.append(" AND r.ipAddress = :ipAddress");
        }
        var query = em().createQuery(jpql.toString())
                .setParameter("userId", userId.trim())
                .setParameter("time", time)
                .setParameter("preMfaValues", preMfaValues);
        if (trimmedIp != null) {
            query.setParameter("ipAddress", trimmedIp);
        }
        return query.executeUpdate();
    }

    @Override
    public boolean hasCountryBeenUsed(String userId, String countryCode) {
        return hasCountryBeenUsedSince(userId, countryCode, null);
    }

    @Override
    public boolean hasCountryBeenUsedSince(String userId, String countryCode, Instant since) {
        if (userId == null || userId.isBlank() || countryCode == null || countryCode.isBlank()) {
            return false;
        }
        String trimmedUserId = userId.trim();
        String normalizedCountry = countryCode.trim().toUpperCase(Locale.ROOT);
        if (since == null) {
            Boolean result = em().createQuery(
                            "SELECT CASE WHEN EXISTS ("
                                    + "SELECT 1 FROM LoginRecordEntity r "
                                    + "WHERE r.userId = :userId "
                                    + "AND r.countryCode = :countryCode "
                                    + "AND r.riskFlags IN :completedValues"
                                    + ") THEN true ELSE false END",
                            Boolean.class)
                    .setParameter("userId", trimmedUserId)
                    .setParameter("countryCode", normalizedCountry)
                    .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                    .setHint(AvailableHints.HINT_READ_ONLY, true)
                    .getSingleResult();
            return Boolean.TRUE.equals(result);
        }
        Boolean result = em().createQuery(
                        "SELECT CASE WHEN EXISTS ("
                                + "SELECT 1 FROM LoginRecordEntity r "
                                + "WHERE r.userId = :userId "
                                + "AND r.countryCode = :countryCode "
                                + "AND r.time >= :since "
                                + "AND r.riskFlags IN :completedValues"
                                + ") THEN true ELSE false END",
                        Boolean.class)
                .setParameter("userId", trimmedUserId)
                .setParameter("countryCode", normalizedCountry)
                .setParameter("since", since)
                .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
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
                                + "AND r.riskFlags IN :cleanValues"
                                + ") THEN true ELSE false END",
                        Boolean.class)
                .setParameter("userId", userId.trim())
                .setParameter("countryCode", countryCode.trim().toUpperCase(Locale.ROOT))
                .setParameter("beforeTime", beforeTime)
                .setParameter("cleanValues", RiskFlags.CLEAN_NETWORK_VALUES)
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
                                + "AND r.riskFlags IN :cleanValues"
                                + ") THEN true ELSE false END",
                        Boolean.class)
                .setParameter("userId", userId.trim())
                .setParameter("asn", asn)
                .setParameter("countryCode", countryCode.trim().toUpperCase(Locale.ROOT))
                .setParameter("beforeTime", beforeTime)
                .setParameter("cleanValues", RiskFlags.CLEAN_NETWORK_VALUES)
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
                        "SELECT DISTINCT r.userId FROM LoginRecordEntity r "
                                + "WHERE r.deviceId = :deviceId AND r.riskFlags IN :completedValues",
                        String.class)
                .setParameter("deviceId", deviceId)
                .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                .setMaxResults(maxToCount)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();
        return users.size();
    }

    @Override
    public SharedDeviceEvaluation evaluateSharedDeviceForLogin(
            byte[] deviceId,
            String currentUserId,
            SharedDevicePolicy policy,
            SharedDevicePolicy.ResolvedIgnoredFederations ignoredFederations,
            int threshold
    ) {
        if (deviceId == null || deviceId.length != 16 || threshold <= 0) {
            return SharedDeviceEvaluation.NONE;
        }
        SharedDevicePolicy effectivePolicy = policy != null ? policy : SharedDevicePolicy.DEFAULT;
        SharedDevicePolicy.ResolvedIgnoredFederations effectiveIgnored = ignoredFederations != null
                ? ignoredFederations
                : SharedDevicePolicy.ResolvedIgnoredFederations.EMPTY;

        int maxUserProbe = Math.max(threshold * 16, 128);
        List<String> existingList = em().createQuery(
                        "SELECT DISTINCT r.userId FROM LoginRecordEntity r "
                                + "WHERE r.deviceId = :deviceId AND r.riskFlags IN :completedValues",
                        String.class)
                .setParameter("deviceId", deviceId)
                .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                .setMaxResults(maxUserProbe)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        Set<String> existingUserIds = new LinkedHashSet<>(existingList);
        String trimmedCurrent = currentUserId != null && !currentUserId.isBlank() ? currentUserId.trim() : null;
        Set<String> allUserIds = new LinkedHashSet<>(existingUserIds);
        if (trimmedCurrent != null) {
            allUserIds.add(trimmedCurrent);
        }

        // Fast path: if even raw user count (including current user) is below threshold,
        // person-deduplicated count cannot reach threshold -> zero USER_ENTITY / USER_ATTRIBUTE lookups.
        if (allUserIds.size() < threshold) {
            return new SharedDeviceEvaluation(existingUserIds.size(), allUserIds.size());
        }

        boolean needsPolicyFilter = !effectiveIgnored.isEmpty()
                || effectivePolicy.hasPersonAttribute()
                || effectivePolicy.hasIgnoredAttribute();
        if (!needsPolicyFilter) {
            return new SharedDeviceEvaluation(existingUserIds.size(), allUserIds.size());
        }

        Map<String, String> federationByUser = effectiveIgnored.isEmpty()
                ? Map.of()
                : loadFederationLinks(allUserIds);

        Set<String> nonIgnoredUsers = new LinkedHashSet<>();
        for (String uid : allUserIds) {
            if (effectiveIgnored.isEmpty() || !effectiveIgnored.isIgnored(federationByUser.get(uid))) {
                nonIgnoredUsers.add(uid);
            }
        }
        if (nonIgnoredUsers.size() < threshold) {
            int prev = 0;
            for (String uid : existingUserIds) {
                if (nonIgnoredUsers.contains(uid)) {
                    prev++;
                }
            }
            return new SharedDeviceEvaluation(prev, nonIgnoredUsers.size());
        }

        UserAttributeLookup attrs = loadUserAttributes(
                nonIgnoredUsers,
                effectivePolicy.personAttribute(),
                effectivePolicy.ignoredAttribute());

        Set<String> prevPersons = new HashSet<>();
        Set<String> currPersons = new HashSet<>();
        for (String uid : nonIgnoredUsers) {
            if (attrs.ignoredUserIds().contains(uid)) {
                continue;
            }
            String personKey = resolvePersonKey(uid, attrs.personIdByUser().get(uid));
            currPersons.add(personKey);
            if (existingUserIds.contains(uid)) {
                prevPersons.add(personKey);
            }
        }
        return new SharedDeviceEvaluation(prevPersons.size(), currPersons.size());
    }

    @Override
    public int markDeviceRowsShared(byte[] deviceId) {
        if (deviceId == null || deviceId.length != 16) {
            return 0;
        }
        List<Integer> unsharedValues = RiskFlags.valuesWithoutBit(RiskFlags.SHARED_DEVICE).stream()
                .filter(v -> !RiskFlags.hasFlag(v, RiskFlags.PRE_MFA_ATTEMPT))
                .toList();
        List<Object[]> rows = em().createQuery(
                        "SELECT r.id, r.riskFlags FROM LoginRecordEntity r "
                                + "WHERE r.deviceId = :deviceId AND r.riskFlags IN :unsharedValues",
                        Object[].class)
                .setParameter("deviceId", deviceId)
                .setParameter("unsharedValues", unsharedValues)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();
        if (rows.isEmpty()) {
            return 0;
        }
        Map<Integer, List<Long>> idsByNewFlags = new HashMap<>();
        for (Object[] row : rows) {
            if (row[0] instanceof Long id && row[1] instanceof Number n) {
                int newFlags = n.intValue() | RiskFlags.SHARED_DEVICE;
                idsByNewFlags.computeIfAbsent(newFlags, k -> new ArrayList<>()).add(id);
            }
        }
        int updated = 0;
        for (Map.Entry<Integer, List<Long>> entry : idsByNewFlags.entrySet()) {
            updated += em().createNativeQuery(
                            "UPDATE geoaware_login SET RISK_FLAGS = :newFlags WHERE ID IN (:ids)")
                    .setParameter("newFlags", entry.getKey())
                    .setParameter("ids", entry.getValue())
                    .executeUpdate();
        }
        return updated;
    }

    @Override
    public Map<String, Long> countDistinctUsersByDeviceIds(
            String realmId,
            Collection<byte[]> deviceIds,
            SharedDevicePolicy policy,
            SharedDevicePolicy.ResolvedIgnoredFederations ignoredFederations
    ) {
        if (realmId == null || realmId.isBlank() || deviceIds == null || deviceIds.isEmpty()) {
            return Map.of();
        }
        Map<String, byte[]> uniqueByHex = new LinkedHashMap<>();
        for (byte[] id : deviceIds) {
            String hex = DeviceCookieHelper.formatHex(id);
            if (hex != null) {
                uniqueByHex.putIfAbsent(hex, id);
            }
        }
        if (uniqueByHex.isEmpty()) {
            return Map.of();
        }

        SharedDevicePolicy effectivePolicy = policy != null ? policy : SharedDevicePolicy.DEFAULT;
        SharedDevicePolicy.ResolvedIgnoredFederations effectiveIgnored = ignoredFederations != null
                ? ignoredFederations
                : SharedDevicePolicy.ResolvedIgnoredFederations.EMPTY;

        boolean simpleCount = effectiveIgnored.isEmpty()
                && !effectivePolicy.hasPersonAttribute()
                && !effectivePolicy.hasIgnoredAttribute();
        if (simpleCount) {
            List<Object[]> rows = em().createQuery(
                            "SELECT r.deviceId, COUNT(DISTINCT r.userId) "
                                    + "FROM LoginRecordEntity r "
                                    + "INNER JOIN UserEntity u ON u.id = r.userId "
                                    + "WHERE r.deviceId IN :deviceIds AND u.realmId = :realmId "
                                    + "AND r.riskFlags IN :completedValues "
                                    + "GROUP BY r.deviceId",
                            Object[].class)
                    .setParameter("deviceIds", new ArrayList<>(uniqueByHex.values()))
                    .setParameter("realmId", realmId.trim())
                    .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                    .setHint(AvailableHints.HINT_READ_ONLY, true)
                    .getResultList();

            Map<String, Long> counts = new HashMap<>(rows.size());
            for (Object[] row : rows) {
                if (row[0] instanceof byte[] bytes && row[1] instanceof Number n) {
                    String hex = DeviceCookieHelper.formatHex(bytes);
                    if (hex != null) {
                        counts.put(hex, n.longValue());
                    }
                }
            }
            return counts;
        }

        List<Object[]> pairs = em().createQuery(
                        "SELECT DISTINCT r.deviceId, r.userId, u.federationLink "
                                + "FROM LoginRecordEntity r "
                                + "INNER JOIN UserEntity u ON u.id = r.userId "
                                + "WHERE r.deviceId IN :deviceIds AND u.realmId = :realmId "
                                + "AND r.riskFlags IN :completedValues",
                        Object[].class)
                .setParameter("deviceIds", new ArrayList<>(uniqueByHex.values()))
                .setParameter("realmId", realmId.trim())
                .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        Map<String, Set<String>> usersByDevice = new HashMap<>();
        Set<String> allUserIds = new HashSet<>();
        for (Object[] row : pairs) {
            if (!(row[0] instanceof byte[] bytes) || !(row[1] instanceof String uid)) {
                continue;
            }
            String fedLink = row[2] instanceof String s ? s : null;
            if (effectiveIgnored.isIgnored(fedLink)) {
                continue;
            }
            String hex = DeviceCookieHelper.formatHex(bytes);
            if (hex != null) {
                usersByDevice.computeIfAbsent(hex, k -> new HashSet<>()).add(uid);
                allUserIds.add(uid);
            }
        }

        // Only query USER_ATTRIBUTE for users on devices with >= 2 users (or all if ignoredAttribute is active).
        Set<String> attrLookupUsers = new HashSet<>();
        if (effectivePolicy.hasIgnoredAttribute()) {
            attrLookupUsers.addAll(allUserIds);
        } else if (effectivePolicy.hasPersonAttribute()) {
            for (Set<String> devUsers : usersByDevice.values()) {
                if (devUsers.size() >= 2) {
                    attrLookupUsers.addAll(devUsers);
                }
            }
        }

        UserAttributeLookup attrs = loadUserAttributes(
                attrLookupUsers,
                effectivePolicy.personAttribute(),
                effectivePolicy.ignoredAttribute());

        Map<String, Long> counts = new HashMap<>(usersByDevice.size());
        for (Map.Entry<String, Set<String>> entry : usersByDevice.entrySet()) {
            Set<String> persons = new HashSet<>();
            for (String uid : entry.getValue()) {
                if (attrs.ignoredUserIds().contains(uid)) {
                    continue;
                }
                persons.add(resolvePersonKey(uid, attrs.personIdByUser().get(uid)));
            }
            counts.put(entry.getKey(), (long) persons.size());
        }
        return counts;
    }

    @Override
    public SharedDevicePage findSharedDevicesPage(SharedDeviceQuery query, NetworkIntelProvider networkIntel) {
        if (query == null || query.realmId() == null || query.realmId().isBlank() || query.max() <= 0) {
            return new SharedDevicePage(List.of(), 0L, false);
        }
        String trimmedRealmId = query.realmId().trim();
        int effectiveMinUsers = Math.max(2, query.minUsers());
        SharedDevicePolicy policy = query.policy() != null ? query.policy() : SharedDevicePolicy.DEFAULT;
        SharedDevicePolicy.ResolvedIgnoredFederations ignoredFeds = query.ignoredFederations() != null
                ? query.ignoredFederations()
                : SharedDevicePolicy.ResolvedIgnoredFederations.EMPTY;
        SharedDeviceQuery.Scope scope = query.scope() != null ? query.scope() : SharedDeviceQuery.Scope.ALL;
        SharedDeviceQuery.Sort sort = query.sort() != null ? query.sort() : SharedDeviceQuery.Sort.USERS;
        String searchLower = query.search() != null && !query.search().isBlank()
                ? query.search().trim().toLowerCase(Locale.ROOT)
                : null;
        int first = Math.max(0, query.first());
        int max = Math.max(1, query.max());

        boolean exactDeviceLookup = query.deviceId() != null && query.deviceId().length == 16;
        final int candidateCap = 2000;
        List<byte[]> candidateDeviceIds;
        boolean hitCandidateCap = false;

        if (exactDeviceLookup) {
            candidateDeviceIds = List.of(query.deviceId());
        } else {
            // Step 1: Pure covering index scan on idx_geoaware_login_device_user (DEVICE_ID, USER_ID).
            // Any device with >= minUsers distinct people MUST have >= minUsers distinct user IDs.
            candidateDeviceIds = em().createQuery(
                            "SELECT r.deviceId FROM LoginRecordEntity r "
                                    + "WHERE r.deviceId IS NOT NULL "
                                    + "GROUP BY r.deviceId "
                                    + "HAVING COUNT(DISTINCT r.userId) >= :minUsers "
                                    + "ORDER BY COUNT(DISTINCT r.userId) DESC, COUNT(r) DESC",
                            byte[].class)
                    .setParameter("minUsers", (long) effectiveMinUsers)
                    .setMaxResults(candidateCap)
                    .setHint(AvailableHints.HINT_READ_ONLY, true)
                    .getResultList();
            hitCandidateCap = candidateDeviceIds.size() >= candidateCap;
        }

        if (candidateDeviceIds.isEmpty()) {
            return new SharedDevicePage(List.of(), 0L, false);
        }

        // Step 2: Aggregate strictly within the realm in chunks of 250 devices, applying
        // ignored-federation and person-attribute (e.g. UGOPersonId) deduplication + inline user previews.
        List<DeviceAggregate> aggregates = new ArrayList<>();
        final int chunkSize = 250;
        for (int start = 0; start < candidateDeviceIds.size(); start += chunkSize) {
            List<byte[]> chunk = candidateDeviceIds.subList(start, Math.min(candidateDeviceIds.size(), start + chunkSize));
            List<Object[]> rows = em().createQuery(
                            "SELECT r.deviceId, r.userId, u.username, u.federationLink, COUNT(r), MAX(r.time) "
                                    + "FROM LoginRecordEntity r "
                                    + "INNER JOIN UserEntity u ON u.id = r.userId "
                                    + "WHERE r.deviceId IN :deviceIds AND u.realmId = :realmId "
                                    + "AND r.riskFlags IN :completedValues "
                                    + "GROUP BY r.deviceId, r.userId, u.username, u.federationLink",
                            Object[].class)
                    .setParameter("deviceIds", chunk)
                    .setParameter("realmId", trimmedRealmId)
                    .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                    .setHint(AvailableHints.HINT_READ_ONLY, true)
                    .getResultList();

            if (rows.isEmpty()) {
                continue;
            }

            Map<String, DeviceAccumulator> byDevice = new LinkedHashMap<>();
            Set<String> nonIgnoredUserIds = new HashSet<>();
            for (Object[] row : rows) {
                if (!(row[0] instanceof byte[] devBytes) || !(row[1] instanceof String uid)) {
                    continue;
                }
                String hex = DeviceCookieHelper.formatHex(devBytes);
                if (hex == null) {
                    continue;
                }
                String username = row[2] instanceof String s ? s : null;
                String fedLink = row[3] instanceof String s ? s : null;
                long userLogins = row[4] instanceof Number n ? n.longValue() : 0L;
                Instant userLastSeen = row[5] instanceof Instant inst ? inst : null;
                boolean fedIgnored = ignoredFeds.isIgnored(fedLink);

                DeviceAccumulator acc = byDevice.computeIfAbsent(hex, k -> new DeviceAccumulator(devBytes, hex));
                acc.totalLogins += userLogins;
                if (userLastSeen != null && (acc.lastSeen == null || userLastSeen.isAfter(acc.lastSeen))) {
                    acc.lastSeen = userLastSeen;
                }
                if (username != null) {
                    acc.allUsernamesLower.add(username.toLowerCase(Locale.ROOT));
                }
                if (!fedIgnored) {
                    acc.activeUsers.add(new DeviceUserRow(uid, username, userLastSeen));
                    nonIgnoredUserIds.add(uid);
                }
            }

            UserAttributeLookup attrs = loadUserAttributes(
                    nonIgnoredUserIds,
                    policy.personAttribute(),
                    policy.ignoredAttribute());

            for (DeviceAccumulator acc : byDevice.values()) {
                Map<String, PersonGroup> persons = new LinkedHashMap<>();
                int activeAccounts = 0;
                for (DeviceUserRow u : acc.activeUsers) {
                    if (attrs.ignoredUserIds().contains(u.userId())) {
                        continue;
                    }
                    activeAccounts++;
                    String personKey = resolvePersonKey(u.userId(), attrs.personIdByUser().get(u.userId()));
                    PersonGroup group = persons.get(personKey);
                    if (group == null) {
                        persons.put(personKey, new PersonGroup(u.userId(), u.username(), u.lastSeen(), 1));
                    } else {
                        group.accountCount++;
                        if (u.lastSeen() != null && (group.lastSeen == null || u.lastSeen().isAfter(group.lastSeen))) {
                            group.userId = u.userId();
                            group.username = u.username();
                            group.lastSeen = u.lastSeen();
                        }
                    }
                }

                long distinctPersons = persons.size();
                if (!exactDeviceLookup && distinctPersons < effectiveMinUsers) {
                    continue;
                }
                if (exactDeviceLookup && acc.totalLogins <= 0) {
                    continue;
                }

                List<SharedDevicePreviewUser> previewUsers = persons.values().stream()
                        .sorted(Comparator.comparing(
                                (PersonGroup g) -> g.lastSeen,
                                Comparator.nullsLast(Comparator.reverseOrder())))
                        .limit(3)
                        .map(g -> new SharedDevicePreviewUser(
                                g.userId,
                                g.username != null && !g.username.isBlank() ? g.username : g.userId,
                                g.accountCount))
                        .toList();

                aggregates.add(new DeviceAggregate(
                        acc.deviceId,
                        acc.hex,
                        distinctPersons,
                        activeAccounts,
                        acc.totalLogins,
                        acc.lastSeen,
                        previewUsers,
                        acc.allUsernamesLower));
            }
        }

        if (aggregates.isEmpty()) {
            return new SharedDevicePage(List.of(), 0L, false);
        }

        aggregates.sort(comparatorFor(sort));

        // Step 3: Resolve latest login records + on-campus/external classification + pagination.
        boolean needsPostFilter = scope != SharedDeviceQuery.Scope.ALL || searchLower != null;
        if (!needsPostFilter) {
            Long total = hitCandidateCap ? null : (long) aggregates.size();
            boolean hasMore = first + max < aggregates.size();
            if (first >= aggregates.size()) {
                return new SharedDevicePage(List.of(), total, false);
            }
            List<DeviceAggregate> pageSlice = aggregates.subList(first, Math.min(aggregates.size(), first + max));
            Map<String, LoginRecordEntity> latestByHex = findLatestLoginsForDevicesInRealm(pageSlice, trimmedRealmId);
            List<SharedDeviceSummary> summaries = new ArrayList<>(pageSlice.size());
            for (DeviceAggregate agg : pageSlice) {
                summaries.add(buildSharedDeviceSummary(agg, latestByHex.get(agg.hex()), networkIntel));
            }
            return new SharedDevicePage(summaries, total, hasMore);
        }

        List<SharedDeviceSummary> matched = new ArrayList<>(max + 1);
        int skipped = 0;
        boolean hasMore = false;
        final int batchSize = 40;
        for (int start = 0; start < aggregates.size(); start += batchSize) {
            List<DeviceAggregate> batch = aggregates.subList(start, Math.min(aggregates.size(), start + batchSize));
            Map<String, LoginRecordEntity> latestByHex = findLatestLoginsForDevicesInRealm(batch, trimmedRealmId);
            for (DeviceAggregate agg : batch) {
                SharedDeviceSummary summary = buildSharedDeviceSummary(agg, latestByHex.get(agg.hex()), networkIntel);
                if (scope == SharedDeviceQuery.Scope.CAMPUS && !summary.onCampus()) {
                    continue;
                }
                if (scope == SharedDeviceQuery.Scope.EXTERNAL && summary.onCampus()) {
                    continue;
                }
                if (searchLower != null && !matchesSharedDeviceSearch(summary, agg, searchLower)) {
                    continue;
                }
                if (skipped < first) {
                    skipped++;
                    continue;
                }
                if (matched.size() < max) {
                    matched.add(summary);
                } else {
                    hasMore = true;
                    break;
                }
            }
            if (hasMore) {
                break;
            }
        }
        Long total = !hasMore && !hitCandidateCap ? (long) (skipped + matched.size()) : null;
        return new SharedDevicePage(matched, total, hasMore);
    }

    @Override
    public List<SharedDeviceUserDetail> findUsersForSharedDevice(
            String realmId,
            byte[] deviceId,
            SharedDevicePolicy policy,
            SharedDevicePolicy.ResolvedIgnoredFederations ignoredFederations
    ) {
        if (realmId == null || realmId.isBlank() || deviceId == null || deviceId.length != 16) {
            return List.of();
        }
        String trimmedRealmId = realmId.trim();
        SharedDevicePolicy effectivePolicy = policy != null ? policy : SharedDevicePolicy.DEFAULT;
        SharedDevicePolicy.ResolvedIgnoredFederations effectiveIgnored = ignoredFederations != null
                ? ignoredFederations
                : SharedDevicePolicy.ResolvedIgnoredFederations.EMPTY;

        List<Object[]> rows = em().createQuery(
                        "SELECT r.userId, u.username, u.federationLink, COUNT(r), MIN(r.time), MAX(r.time), "
                                + "SUM(CASE WHEN r.emailSent = true THEN 1 ELSE 0 END) "
                                + "FROM LoginRecordEntity r "
                                + "INNER JOIN UserEntity u ON u.id = r.userId "
                                + "WHERE r.deviceId = :deviceId AND u.realmId = :realmId "
                                + "AND r.riskFlags IN :completedValues "
                                + "GROUP BY r.userId, u.username, u.federationLink "
                                + "ORDER BY MAX(r.time) DESC",
                        Object[].class)
                .setParameter("deviceId", deviceId)
                .setParameter("realmId", trimmedRealmId)
                .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        if (rows.isEmpty()) {
            return List.of();
        }

        List<String> userIds = new ArrayList<>(rows.size());
        Map<String, Instant> maxTimeByUser = new HashMap<>(rows.size());
        for (Object[] row : rows) {
            if (row[0] instanceof String uid) {
                userIds.add(uid);
                if (row[5] instanceof Instant inst) {
                    maxTimeByUser.put(uid, inst);
                }
            }
        }

        // Batched distinct risk flags per user on this device (portable bitwise OR in Java)
        Map<String, Integer> riskFlagsByUser = new HashMap<>();
        List<Object[]> flagRows = em().createQuery(
                        "SELECT DISTINCT r.userId, r.riskFlags FROM LoginRecordEntity r "
                                + "WHERE r.deviceId = :deviceId AND r.userId IN :userIds AND r.riskFlags > 0",
                        Object[].class)
                .setParameter("deviceId", deviceId)
                .setParameter("userIds", userIds)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();
        for (Object[] fr : flagRows) {
            if (fr[0] instanceof String uid && fr[1] instanceof Number n) {
                riskFlagsByUser.merge(uid, n.intValue(), (a, b) -> a | b);
            }
        }

        // Batched latest (ipAddress, countryCode) per user on this device
        Map<String, Object[]> latestNetByUser = new HashMap<>();
        if (!maxTimeByUser.isEmpty()) {
            List<Object[]> netRows = em().createQuery(
                            "SELECT r.userId, r.time, r.id, r.ipAddress, r.countryCode FROM LoginRecordEntity r "
                                    + "WHERE r.deviceId = :deviceId AND r.userId IN :userIds AND r.time IN :maxTimes",
                            Object[].class)
                    .setParameter("deviceId", deviceId)
                    .setParameter("userIds", userIds)
                    .setParameter("maxTimes", new ArrayList<>(new HashSet<>(maxTimeByUser.values())))
                    .setHint(AvailableHints.HINT_READ_ONLY, true)
                    .getResultList();
            for (Object[] nr : netRows) {
                if (!(nr[0] instanceof String uid) || !(nr[1] instanceof Instant t)) {
                    continue;
                }
                if (!Objects.equals(t, maxTimeByUser.get(uid))) {
                    continue;
                }
                long id = nr[2] instanceof Number n ? n.longValue() : 0L;
                Object[] existing = latestNetByUser.get(uid);
                long existingId = existing != null && existing[2] instanceof Number n ? n.longValue() : Long.MIN_VALUE;
                if (existing == null || id > existingId) {
                    latestNetByUser.put(uid, nr);
                }
            }
        }

        UserAttributeLookup attrs = loadUserAttributes(
                userIds,
                effectivePolicy.personAttribute(),
                effectivePolicy.ignoredAttribute());

        List<SharedDeviceUserDetail> details = new ArrayList<>(rows.size());
        for (Object[] row : rows) {
            if (!(row[0] instanceof String uid)) {
                continue;
            }
            String username = row[1] instanceof String s ? s : null;
            String fedLink = row[2] instanceof String s ? s : null;
            long loginCount = row[3] instanceof Number n ? n.longValue() : 0L;
            Instant firstSeen = row[4] instanceof Instant inst ? inst : null;
            Instant lastSeen = row[5] instanceof Instant inst ? inst : null;
            long emailSentCount = row[6] instanceof Number n ? n.longValue() : 0L;

            boolean ignored = effectiveIgnored.isIgnored(fedLink) || attrs.ignoredUserIds().contains(uid);
            String personId = attrs.personIdByUser().get(uid);
            Object[] latestNet = latestNetByUser.get(uid);
            String lastIp = latestNet != null && latestNet[3] instanceof String s ? s : null;
            String lastCountry = latestNet != null && latestNet[4] instanceof String s ? s : null;
            int combinedFlags = riskFlagsByUser.getOrDefault(uid, RiskFlags.NONE);

            details.add(new SharedDeviceUserDetail(
                    uid,
                    username,
                    fedLink,
                    personId,
                    ignored,
                    loginCount,
                    firstSeen,
                    lastSeen,
                    lastIp,
                    lastCountry,
                    combinedFlags,
                    emailSentCount));
        }

        details.sort(Comparator.comparing(SharedDeviceUserDetail::ignored)
                .thenComparing(SharedDeviceUserDetail::lastSeen, Comparator.nullsLast(Comparator.reverseOrder())));
        return details;
    }

    private record UserAttributeLookup(Map<String, String> personIdByUser, Set<String> ignoredUserIds) {
        static final UserAttributeLookup EMPTY = new UserAttributeLookup(Map.of(), Set.of());
    }

    private record DeviceUserRow(String userId, String username, Instant lastSeen) {
    }

    private static final class PersonGroup {
        String userId;
        String username;
        Instant lastSeen;
        int accountCount;

        PersonGroup(String userId, String username, Instant lastSeen, int accountCount) {
            this.userId = userId;
            this.username = username;
            this.lastSeen = lastSeen;
            this.accountCount = accountCount;
        }
    }

    private static final class DeviceAccumulator {
        final byte[] deviceId;
        final String hex;
        long totalLogins;
        Instant lastSeen;
        final List<DeviceUserRow> activeUsers = new ArrayList<>();
        final Set<String> allUsernamesLower = new HashSet<>();

        DeviceAccumulator(byte[] deviceId, String hex) {
            this.deviceId = deviceId;
            this.hex = hex;
        }
    }

    private record DeviceAggregate(
            byte[] deviceId,
            String hex,
            long distinctPersonCount,
            long distinctAccountCount,
            long loginCount,
            Instant lastSeen,
            List<SharedDevicePreviewUser> previewUsers,
            Set<String> allUsernamesLower
    ) {
    }

    private static String resolvePersonKey(String userId, String personAttrValue) {
        if (personAttrValue != null && !personAttrValue.isBlank()) {
            return "attr:" + personAttrValue.trim();
        }
        return "uid:" + userId;
    }

    private static Comparator<DeviceAggregate> comparatorFor(SharedDeviceQuery.Sort sort) {
        return switch (sort) {
            case LAST_SEEN -> Comparator.comparing(DeviceAggregate::lastSeen, Comparator.nullsLast(Comparator.reverseOrder()))
                    .thenComparing(Comparator.comparingLong(DeviceAggregate::distinctPersonCount).reversed())
                    .thenComparing(Comparator.comparingLong(DeviceAggregate::loginCount).reversed());
            case LOGINS -> Comparator.comparingLong(DeviceAggregate::loginCount).reversed()
                    .thenComparing(Comparator.comparingLong(DeviceAggregate::distinctPersonCount).reversed())
                    .thenComparing(DeviceAggregate::lastSeen, Comparator.nullsLast(Comparator.reverseOrder()));
            case USERS -> Comparator.comparingLong(DeviceAggregate::distinctPersonCount).reversed()
                    .thenComparing(DeviceAggregate::lastSeen, Comparator.nullsLast(Comparator.reverseOrder()))
                    .thenComparing(Comparator.comparingLong(DeviceAggregate::loginCount).reversed());
        };
    }

    private Map<String, String> loadFederationLinks(Collection<String> userIds) {
        if (userIds == null || userIds.isEmpty()) {
            return Map.of();
        }
        List<String> all = new ArrayList<>(userIds);
        Map<String, String> result = new HashMap<>(all.size());
        final int chunkSize = 500;
        for (int start = 0; start < all.size(); start += chunkSize) {
            List<String> chunk = all.subList(start, Math.min(all.size(), start + chunkSize));
            List<Object[]> rows = em().createQuery(
                            "SELECT u.id, u.federationLink FROM UserEntity u WHERE u.id IN :userIds",
                            Object[].class)
                    .setParameter("userIds", chunk)
                    .setHint(AvailableHints.HINT_READ_ONLY, true)
                    .getResultList();
            for (Object[] row : rows) {
                if (row[0] instanceof String uid) {
                    result.put(uid, row[1] instanceof String s ? s : null);
                }
            }
        }
        return result;
    }

    private UserAttributeLookup loadUserAttributes(
            Collection<String> userIds,
            String personAttribute,
            String ignoredAttribute
    ) {
        if (userIds == null || userIds.isEmpty()) {
            return UserAttributeLookup.EMPTY;
        }
        List<String> attrNames = new ArrayList<>(2);
        if (personAttribute != null && !personAttribute.isBlank()) {
            attrNames.add(personAttribute);
        }
        if (ignoredAttribute != null && !ignoredAttribute.isBlank() && !ignoredAttribute.equals(personAttribute)) {
            attrNames.add(ignoredAttribute);
        }
        if (attrNames.isEmpty()) {
            return UserAttributeLookup.EMPTY;
        }

        List<String> all = new ArrayList<>(userIds);
        Map<String, String> personIdByUser = new HashMap<>();
        Set<String> ignoredUserIds = new HashSet<>();
        final int chunkSize = 500;
        for (int start = 0; start < all.size(); start += chunkSize) {
            List<String> chunk = all.subList(start, Math.min(all.size(), start + chunkSize));
            List<Object[]> rows = em().createQuery(
                            "SELECT a.user.id, a.name, a.value FROM UserAttributeEntity a "
                                    + "WHERE a.user.id IN :userIds AND a.name IN :attrNames",
                            Object[].class)
                    .setParameter("userIds", chunk)
                    .setParameter("attrNames", attrNames)
                    .setHint(AvailableHints.HINT_READ_ONLY, true)
                    .getResultList();
            for (Object[] row : rows) {
                if (!(row[0] instanceof String uid) || !(row[1] instanceof String name)) {
                    continue;
                }
                String value = row[2] instanceof String s ? s : null;
                if (personAttribute != null && personAttribute.equals(name) && value != null && !value.isBlank()) {
                    personIdByUser.putIfAbsent(uid, value.trim());
                }
                if (ignoredAttribute != null && ignoredAttribute.equals(name) && SharedDevicePolicy.isTruthyAttributeValue(value)) {
                    ignoredUserIds.add(uid);
                }
            }
        }
        return new UserAttributeLookup(personIdByUser, ignoredUserIds);
    }

    private Map<String, LoginRecordEntity> findLatestLoginsForDevicesInRealm(
            List<DeviceAggregate> aggregates,
            String realmId
    ) {
        if (aggregates == null || aggregates.isEmpty()) {
            return Map.of();
        }
        List<byte[]> deviceIds = new ArrayList<>(aggregates.size());
        Set<Instant> lastSeens = new HashSet<>();
        Map<String, Instant> expectedLastSeen = new HashMap<>(aggregates.size());
        for (DeviceAggregate agg : aggregates) {
            deviceIds.add(agg.deviceId());
            if (agg.lastSeen() != null) {
                lastSeens.add(agg.lastSeen());
                expectedLastSeen.put(agg.hex(), agg.lastSeen());
            }
        }
        if (lastSeens.isEmpty()) {
            return Map.of();
        }

        List<LoginRecordEntity> candidates = em().createQuery(
                        "SELECT r FROM LoginRecordEntity r "
                                + "INNER JOIN UserEntity u ON u.id = r.userId "
                                + "LEFT JOIN FETCH r.asn "
                                + "LEFT JOIN FETCH r.userAgent "
                                + "WHERE r.deviceId IN :deviceIds AND u.realmId = :realmId AND r.time IN :lastSeens",
                        LoginRecordEntity.class)
                .setParameter("deviceIds", deviceIds)
                .setParameter("realmId", realmId)
                .setParameter("lastSeens", new ArrayList<>(lastSeens))
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        Map<String, LoginRecordEntity> latestByHex = new HashMap<>(aggregates.size());
        for (LoginRecordEntity entity : candidates) {
            String hex = DeviceCookieHelper.formatHex(entity.getDeviceId());
            if (hex == null || !Objects.equals(entity.getTime(), expectedLastSeen.get(hex))) {
                continue;
            }
            LoginRecordEntity existing = latestByHex.get(hex);
            if (existing == null || (entity.getId() != null && (existing.getId() == null || entity.getId() > existing.getId()))) {
                latestByHex.put(hex, entity);
            }
        }
        return latestByHex;
    }

    private static SharedDeviceSummary buildSharedDeviceSummary(
            DeviceAggregate agg,
            LoginRecordEntity latest,
            NetworkIntelProvider networkIntel
    ) {
        String lastIp = latest != null ? latest.getIpAddress() : null;
        Long lastAsn = latest != null && latest.getAsn() != null ? latest.getAsn().getAsn() : null;
        NetworkClassification classification = networkIntel != null
                ? networkIntel.classify(lastIp, lastAsn)
                : NetworkClassification.NONE;
        return new SharedDeviceSummary(
                agg.deviceId(),
                agg.distinctPersonCount(),
                agg.distinctAccountCount(),
                agg.loginCount(),
                agg.lastSeen() != null ? agg.lastSeen() : (latest != null ? latest.getTime() : null),
                lastIp,
                latest != null ? latest.getCountryCode() : null,
                lastAsn,
                latest != null && latest.getAsn() != null ? latest.getAsn().getAsName() : null,
                latest != null && latest.getUserAgent() != null ? latest.getUserAgent().getBrowser() : null,
                latest != null && latest.getUserAgent() != null ? latest.getUserAgent().getOs() : null,
                classification.trusted(),
                classification.trustedVpn(),
                agg.previewUsers());
    }

    private static boolean matchesSharedDeviceSearch(
            SharedDeviceSummary summary,
            DeviceAggregate agg,
            String searchLower
    ) {
        if (agg.hex().contains(searchLower)) {
            return true;
        }
        if (summary.lastIpAddress() != null && summary.lastIpAddress().toLowerCase(Locale.ROOT).contains(searchLower)) {
            return true;
        }
        if (summary.lastCountryCode() != null && summary.lastCountryCode().toLowerCase(Locale.ROOT).equals(searchLower)) {
            return true;
        }
        if (summary.lastAsName() != null && summary.lastAsName().toLowerCase(Locale.ROOT).contains(searchLower)) {
            return true;
        }
        if (summary.lastAsn() != null) {
            String asnText = "as" + summary.lastAsn();
            if (asnText.contains(searchLower)) {
                return true;
            }
        }
        for (String username : agg.allUsernamesLower()) {
            if (username.contains(searchLower)) {
                return true;
            }
        }
        return false;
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
        long sharedDeviceCount = 0L;
        long preMfaAttemptCount = 0L;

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
            if (RiskFlags.hasFlag(flags, RiskFlags.SHARED_DEVICE)) {
                sharedDeviceCount += count;
            }
            if (RiskFlags.hasFlag(flags, RiskFlags.PRE_MFA_ATTEMPT)) {
                preMfaAttemptCount += count;
            }
        }

        List<String> countries = em().createQuery(
                        "SELECT r.countryCode FROM LoginRecordEntity r "
                                + "WHERE r.userId = :userId AND r.countryCode IS NOT NULL "
                                + "AND r.riskFlags IN :completedValues "
                                + "GROUP BY r.countryCode ORDER BY COUNT(r) DESC, r.countryCode ASC",
                        String.class)
                .setParameter("userId", trimmedUserId)
                .setParameter("completedValues", RiskFlags.COMPLETED_LOGIN_VALUES)
                .setHint(AvailableHints.HINT_READ_ONLY, true)
                .getResultList();

        return new UserLoginSummary(
                total,
                emailSentCount,
                impossibleTravelCount,
                vpnCount,
                hostingCount,
                relayCount,
                sharedDeviceCount,
                preMfaAttemptCount,
                countries);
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
