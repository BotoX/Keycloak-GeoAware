package org.b2code.admin.rest;

import jakarta.ws.rs.*;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.StreamingOutput;
import lombok.RequiredArgsConstructor;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.loginhistory.DeviceCookieHelper;
import org.b2code.loginhistory.LoginHistoryProvider;
import org.b2code.loginhistory.SharedDevicePolicy;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.repository.LoginRecordFilter;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.b2code.persistence.repository.SharedDevicePage;
import org.b2code.persistence.repository.SharedDeviceQuery;
import org.b2code.risk.NetworkIntelProvider;
import org.b2code.risk.RiskFlags;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.storage.UserStorageProvider;

import java.io.BufferedWriter;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;

@JBossLog
@RequiredArgsConstructor
public class GeoAwareAdminResource {

    public static final int DEFAULT_MAX = 20;
    public static final int MAX_PAGE_SIZE = 100;
    public static final int MAX_FIRST = 100_000;
    public static final int EXPORT_BATCH_SIZE = 1000;
    public static final int MAX_EXPORT_ROWS = 50_000;
    public static final int MAX_REALM_EXPORT_ROWS = MAX_EXPORT_ROWS;
    private static final String CSV_MEDIA_TYPE = "text/csv; charset=UTF-8";
    private static final String USER_CSV_HEADER =
            "id,timestamp,ipAddress,countryCode,country,asn,asDomain,asName,emailSent,riskFlags,deviceId,"
                    + "deviceBrowser,deviceOs,deviceOsVersion,deviceType,deviceIsMobile,userAgent\r\n";
    private static final String LOCAL_FEDERATION_LABEL = "Local (non-federated)";
    private static final String REALM_CSV_HEADER =
            "id,userId,username,federation,timestamp,ipAddress,countryCode,country,asn,asDomain,asName,emailSent,riskFlags,deviceId,"
                    + "deviceBrowser,deviceOs,deviceOsVersion,deviceType,deviceIsMobile,userAgent\r\n";

    private final KeycloakSession session;
    private final RealmModel realm;
    private final AdminPermissionEvaluator auth;

    @GET
    @Path("users/{userId}/logins")
    @Produces(MediaType.APPLICATION_JSON)
    public LoginRecordPageRepresentation getUserLogins(
            @PathParam("userId") String userId,
            @QueryParam("ipAddress") String ipAddress,
            @QueryParam("countryCode") String countryCode,
            @QueryParam("excludeCountryCode") String excludeCountryCode,
            @QueryParam("asn") String asn,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("search") String search,
            @QueryParam("emailSent") Boolean emailSent,
            @QueryParam("riskFlag") String riskFlag,
            @QueryParam("deviceId") String deviceId,
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max
    ) {
        UserModel user = requireViewableUser(userId);

        LoginRecordFilter filter = buildFilter(
                user.getId(), null, null, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag, deviceId);
        return queryPage(filter, first, max, false, true);
    }

    @GET
    @Path("users/{userId}/summary")
    @Produces(MediaType.APPLICATION_JSON)
    public UserLoginSummaryRepresentation getUserSummary(@PathParam("userId") String userId) {
        UserModel user = requireViewableUser(userId);

        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        return UserLoginSummaryRepresentation.from(repository.summarizeUser(user.getId()));
    }

    @GET
    @Path("users/{userId}/logins/export")
    @Produces(CSV_MEDIA_TYPE)
    public Response exportUserLogins(
            @PathParam("userId") String userId,
            @QueryParam("ipAddress") String ipAddress,
            @QueryParam("countryCode") String countryCode,
            @QueryParam("excludeCountryCode") String excludeCountryCode,
            @QueryParam("asn") String asn,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("search") String search,
            @QueryParam("emailSent") Boolean emailSent,
            @QueryParam("riskFlag") String riskFlag,
            @QueryParam("deviceId") String deviceId
    ) {
        UserModel user = requireViewableUser(userId);

        LoginRecordFilter filter = buildFilter(
                user.getId(), null, null, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag, deviceId);
        StreamingOutput stream = createCsvStream(filter, false, MAX_EXPORT_ROWS, "user:" + user.getId());
        String filename = buildExportFilename("geoaware-logins-" + safeSlug(user.getUsername(), user.getId()));

        return Response.ok(stream, CSV_MEDIA_TYPE)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header("X-Content-Type-Options", "nosniff")
                .build();
    }

    @GET
    @Path("federations")
    @Produces(MediaType.APPLICATION_JSON)
    public List<UserFederationRepresentation> getUserFederations() {
        auth.users().requireView();

        List<UserFederationRepresentation> result = new ArrayList<>();
        Stream<ComponentModel> providers = realm.getStorageProviders(UserStorageProvider.class);
        if (providers != null) {
            providers
                    .filter(c -> c != null && c.getId() != null)
                    .sorted(Comparator.comparing(
                            c -> c.getName() != null ? c.getName() : c.getId(),
                            String.CASE_INSENSITIVE_ORDER))
                    .map(c -> new UserFederationRepresentation(
                            c.getId(),
                            c.getName() != null && !c.getName().isBlank() ? c.getName() : c.getId(),
                            c.getProviderId()))
                    .forEach(result::add);
        }
        result.add(new UserFederationRepresentation(
                LoginRecordFilter.LOCAL_FEDERATION,
                LOCAL_FEDERATION_LABEL,
                "local"));
        return result;
    }

    @GET
    @Path("shared-devices")
    @Produces(MediaType.APPLICATION_JSON)
    public SharedDevicePageRepresentation getSharedDevices(
            @QueryParam("minUsers") Integer minUsers,
            @QueryParam("scope") String scopeParam,
            @QueryParam("sort") String sortParam,
            @QueryParam("deviceId") String deviceIdParam,
            @QueryParam("search") String search,
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max
    ) {
        auth.users().requireView();

        SharedDevicePolicy policy = resolveSharedDevicePolicy();
        int defaultThreshold = policy.isEnabled()
                ? policy.effectiveThreshold()
                : DeviceCookieHelper.DEFAULT_SHARED_DEVICE_USER_THRESHOLD;
        int effectiveMinUsers = minUsers != null ? Math.max(2, minUsers) : defaultThreshold;
        int clampedFirst = Math.min(Math.max(0, first), MAX_FIRST);
        int clampedMax = max <= 0 ? DEFAULT_MAX : Math.min(max, MAX_PAGE_SIZE);

        byte[] deviceIdBytes = null;
        if (deviceIdParam != null && !deviceIdParam.isBlank()) {
            deviceIdBytes = DeviceCookieHelper.parseHex(deviceIdParam);
            if (deviceIdBytes == null) {
                throw new BadRequestException("Invalid deviceId parameter (expected 32 hex characters)");
            }
        }

        SharedDevicePolicy.ResolvedIgnoredFederations ignoredFeds = policy.resolveIgnoredFederations(realm);
        SharedDeviceQuery query = new SharedDeviceQuery(
                realm.getId(),
                effectiveMinUsers,
                SharedDeviceQuery.Scope.parse(scopeParam),
                SharedDeviceQuery.Sort.parse(sortParam),
                deviceIdBytes,
                search,
                policy,
                ignoredFeds,
                clampedFirst,
                clampedMax);

        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        NetworkIntelProvider networkIntel = session.getProvider(NetworkIntelProvider.class);
        SharedDevicePage page = repository.findSharedDevicesPage(query, networkIntel);
        List<SharedDeviceRepresentation> items = page.items().stream()
                .map(SharedDeviceRepresentation::from)
                .toList();
        return new SharedDevicePageRepresentation(
                items,
                page.total(),
                page.hasMore(),
                defaultThreshold,
                policy.personAttribute());
    }

    @GET
    @Path("shared-devices/{deviceId}/users")
    @Produces(MediaType.APPLICATION_JSON)
    public List<SharedDeviceUserRepresentation> getSharedDeviceUsers(@PathParam("deviceId") String deviceIdParam) {
        auth.users().requireView();

        byte[] deviceIdBytes = DeviceCookieHelper.parseHex(deviceIdParam);
        if (deviceIdBytes == null) {
            throw new BadRequestException("Invalid deviceId path parameter (expected 32 hex characters)");
        }

        SharedDevicePolicy policy = resolveSharedDevicePolicy();
        SharedDevicePolicy.ResolvedIgnoredFederations ignoredFeds = policy.resolveIgnoredFederations(realm);
        Map<String, String> federationNames = loadFederationNameMap();

        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        return repository.findUsersForSharedDevice(realm.getId(), deviceIdBytes, policy, ignoredFeds)
                .stream()
                .map(detail -> {
                    String link = detail.federationId();
                    String fedId = (link == null || link.isBlank()) ? LoginRecordFilter.LOCAL_FEDERATION : link;
                    String fedName = (link == null || link.isBlank())
                            ? LOCAL_FEDERATION_LABEL
                            : federationNames.getOrDefault(link, link);
                    return SharedDeviceUserRepresentation.from(detail, fedId, fedName);
                })
                .toList();
    }

    @GET
    @Path("logins")
    @Produces(MediaType.APPLICATION_JSON)
    public LoginRecordPageRepresentation getRealmLogins(
            @QueryParam("userId") String userId,
            @QueryParam("username") String username,
            @QueryParam("federationId") String federationId,
            @QueryParam("ipAddress") String ipAddress,
            @QueryParam("countryCode") String countryCode,
            @QueryParam("excludeCountryCode") String excludeCountryCode,
            @QueryParam("asn") String asn,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("search") String search,
            @QueryParam("emailSent") Boolean emailSent,
            @QueryParam("riskFlag") String riskFlag,
            @QueryParam("deviceId") String deviceId,
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max
    ) {
        auth.users().requireView();

        UserLookupResult resolved = resolveOptionalUserFilter(userId, username, federationId);
        if (resolved.notFound()) {
            return new LoginRecordPageRepresentation(List.of(), 0L, false);
        }

        LoginRecordFilter filter = buildFilter(
                resolved.userId(), realm.getId(), federationId, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag, deviceId);
        // Avoid multi-second COUNT(*) across millions of realm rows; compute exact total only when scoped to a single user
        boolean computeTotal = resolved.userId() != null;
        return queryPage(filter, first, max, true, computeTotal);
    }

    @GET
    @Path("logins/export")
    @Produces(CSV_MEDIA_TYPE)
    public Response exportRealmLogins(
            @QueryParam("userId") String userId,
            @QueryParam("username") String username,
            @QueryParam("federationId") String federationId,
            @QueryParam("ipAddress") String ipAddress,
            @QueryParam("countryCode") String countryCode,
            @QueryParam("excludeCountryCode") String excludeCountryCode,
            @QueryParam("asn") String asn,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("search") String search,
            @QueryParam("emailSent") Boolean emailSent,
            @QueryParam("riskFlag") String riskFlag,
            @QueryParam("deviceId") String deviceId
    ) {
        auth.users().requireView();

        UserLookupResult resolved = resolveOptionalUserFilter(userId, username, federationId);
        StreamingOutput stream;
        if (resolved.notFound()) {
            String actor = resolveAdminActor();
            String realmName = realm != null ? realm.getName() : "?";
            String filterDesc = filterSummary(null, federationId, ipAddress, countryCode, riskFlag, deviceId);
            stream = output -> {
                output.write(REALM_CSV_HEADER.getBytes(StandardCharsets.UTF_8));
                output.flush();
                auditCsvExport(realmName, actor, "realm", filterDesc, 0);
            };
        } else {
            LoginRecordFilter filter = buildFilter(
                    resolved.userId(), realm.getId(), federationId, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag, deviceId);
            String scope = resolved.userId() != null ? "realm:user:" + resolved.userId() : "realm";
            stream = createCsvStream(filter, true, MAX_EXPORT_ROWS, scope);
        }
        String filename = buildExportFilename("geoaware-realm-" + safeSlug(realm.getName(), "realm"));

        return Response.ok(stream, CSV_MEDIA_TYPE)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header("X-Content-Type-Options", "nosniff")
                .build();
    }

    /**
     * Checks query permission before looking up the user to prevent unauthorized admins from
     * distinguishing 404 (nonexistent UUID) vs 403 (existing UUID), then enforces per-user view permission.
     */
    private UserModel requireViewableUser(String userId) {
        auth.users().requireQuery();
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new NotFoundException("User not found");
        }
        auth.users().requireView(user);
        return user;
    }

    private record UserLookupResult(String userId, boolean notFound) {
        static final UserLookupResult NONE = new UserLookupResult(null, false);
        static final UserLookupResult NOT_FOUND = new UserLookupResult(null, true);
    }

    private record UserMeta(String username, String federationId, String federationName) {
        static final UserMeta EMPTY = new UserMeta(null, null, null);
    }

    private UserLookupResult resolveOptionalUserFilter(String userId, String username, String federationId) {
        UserModel resolvedUser = null;
        if (userId != null && !userId.isBlank()) {
            resolvedUser = session.users().getUserById(realm, userId.trim());
            if (resolvedUser == null) {
                return UserLookupResult.NOT_FOUND;
            }
        } else if (username != null && !username.isBlank()) {
            String trimmed = username.trim();
            resolvedUser = session.users().getUserByUsername(realm, trimmed);
            if (resolvedUser == null) {
                resolvedUser = session.users().getUserById(realm, trimmed);
            }
            if (resolvedUser == null) {
                return UserLookupResult.NOT_FOUND;
            }
        }
        if (resolvedUser != null) {
            auth.users().requireView(resolvedUser);
            if (!matchesFederation(resolvedUser, federationId)) {
                return UserLookupResult.NOT_FOUND;
            }
            return new UserLookupResult(resolvedUser.getId(), false);
        }
        return UserLookupResult.NONE;
    }

    private static boolean matchesFederation(UserModel user, String federationId) {
        if (federationId == null || federationId.isBlank()) {
            return true;
        }
        String trimmed = federationId.trim();
        String link = user.getFederationLink();
        if (LoginRecordFilter.LOCAL_FEDERATION.equals(trimmed)) {
            return link == null || link.isBlank();
        }
        return Objects.equals(trimmed, link);
    }

    private LoginRecordPageRepresentation queryPage(
            LoginRecordFilter filter,
            int first,
            int max,
            boolean includeUserMeta,
            boolean computeTotal
    ) {
        int clampedFirst = Math.min(Math.max(0, first), MAX_FIRST);
        int clampedMax = max <= 0 ? DEFAULT_MAX : Math.min(max, MAX_PAGE_SIZE);

        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        Map<String, UserMeta> userMetaCache = includeUserMeta ? new HashMap<>() : null;
        Map<String, String> federationNames = includeUserMeta ? loadFederationNameMap() : null;
        SharedDevicePolicy sharedPolicy = resolveSharedDevicePolicy();
        SharedDevicePolicy.ResolvedIgnoredFederations ignoredFeds = sharedPolicy.resolveIgnoredFederations(realm);
        int sharedThreshold = sharedPolicy.effectiveThreshold();

        if (computeTotal) {
            List<LoginRecordEntity> pageEntities = repository.findFiltered(filter, clampedFirst, clampedMax);
            Map<String, Long> deviceUserCounts = resolvePageDeviceUserCounts(
                    repository, pageEntities, sharedPolicy, ignoredFeds);
            List<LoginRecordRepresentation> items = pageEntities
                    .stream()
                    .map(entity -> toRepresentation(
                            entity, includeUserMeta, userMetaCache, federationNames, deviceUserCounts, sharedThreshold))
                    .toList();
            long total = repository.countFiltered(filter);
            boolean hasMore = clampedFirst + items.size() < total;
            return new LoginRecordPageRepresentation(items, total, hasMore);
        }

        // Fetch max + 1 rows to determine whether a next page exists without running COUNT(*) over millions of rows
        List<LoginRecordEntity> fetched = repository.findFiltered(filter, clampedFirst, clampedMax + 1);
        boolean hasMore = fetched.size() > clampedMax;
        List<LoginRecordEntity> pageEntities = hasMore ? fetched.subList(0, clampedMax) : fetched;
        Map<String, Long> deviceUserCounts = resolvePageDeviceUserCounts(
                repository, pageEntities, sharedPolicy, ignoredFeds);
        List<LoginRecordRepresentation> items = pageEntities.stream()
                .map(entity -> toRepresentation(
                        entity, includeUserMeta, userMetaCache, federationNames, deviceUserCounts, sharedThreshold))
                .toList();
        return new LoginRecordPageRepresentation(items, null, hasMore);
    }

    private SharedDevicePolicy resolveSharedDevicePolicy() {
        LoginHistoryProvider history = session != null ? session.getProvider(LoginHistoryProvider.class) : null;
        if (history == null) {
            return SharedDevicePolicy.DEFAULT;
        }
        SharedDevicePolicy policy = history.getSharedDevicePolicy();
        return policy != null ? policy : SharedDevicePolicy.DEFAULT;
    }

    private Map<String, Long> resolvePageDeviceUserCounts(
            LoginRecordRepository repository,
            List<LoginRecordEntity> entities,
            SharedDevicePolicy policy,
            SharedDevicePolicy.ResolvedIgnoredFederations ignoredFeds
    ) {
        if (repository == null || realm == null || realm.getId() == null || entities == null || entities.isEmpty()) {
            return Map.of();
        }
        List<byte[]> deviceIds = new ArrayList<>();
        for (LoginRecordEntity entity : entities) {
            if (entity.getDeviceId() != null && entity.getDeviceId().length == DeviceCookieHelper.DEVICE_ID_BYTES) {
                deviceIds.add(entity.getDeviceId());
            }
        }
        if (deviceIds.isEmpty()) {
            return Map.of();
        }
        Map<String, Long> counts = repository.countDistinctUsersByDeviceIds(
                realm.getId(), deviceIds, policy, ignoredFeds);
        return counts != null ? counts : Map.of();
    }

    private LoginRecordRepresentation toRepresentation(
            KeycloakSession activeSession,
            RealmModel activeRealm,
            LoginRecordEntity entity,
            boolean includeUserMeta,
            Map<String, UserMeta> userMetaCache,
            Map<String, String> federationNames,
            Map<String, Long> deviceUserCounts,
            int sharedThreshold
    ) {
        String deviceHex = DeviceCookieHelper.formatHex(entity.getDeviceId());
        Long userCount = deviceHex != null && deviceUserCounts != null ? deviceUserCounts.get(deviceHex) : null;
        boolean shared = userCount != null && sharedThreshold > 0 && userCount >= Math.max(2, sharedThreshold);

        if (!includeUserMeta) {
            return LoginRecordRepresentation.fromEntity(entity, null, null, null, userCount, shared);
        }
        UserMeta meta = resolveUserMetaCached(activeSession, activeRealm, entity.getUserId(), userMetaCache, federationNames);
        return LoginRecordRepresentation.fromEntity(
                entity, meta.username(), meta.federationId(), meta.federationName(), userCount, shared);
    }

    private LoginRecordRepresentation toRepresentation(
            LoginRecordEntity entity,
            boolean includeUserMeta,
            Map<String, UserMeta> userMetaCache,
            Map<String, String> federationNames,
            Map<String, Long> deviceUserCounts,
            int sharedThreshold
    ) {
        return toRepresentation(
                session, realm, entity, includeUserMeta, userMetaCache, federationNames, deviceUserCounts, sharedThreshold);
    }

    private Map<String, String> loadFederationNameMap() {
        Map<String, String> map = new HashMap<>();
        Stream<ComponentModel> providers = realm.getStorageProviders(UserStorageProvider.class);
        if (providers != null) {
            providers.filter(c -> c != null && c.getId() != null).forEach(c ->
                    map.put(c.getId(), c.getName() != null && !c.getName().isBlank() ? c.getName() : c.getId()));
        }
        return map;
    }

    private UserMeta resolveUserMetaCached(
            KeycloakSession activeSession,
            RealmModel activeRealm,
            String userId,
            Map<String, UserMeta> cache,
            Map<String, String> federationNames
    ) {
        if (userId == null) {
            return UserMeta.EMPTY;
        }
        return cache.computeIfAbsent(userId, id -> {
            UserModel user = activeRealm != null ? activeSession.users().getUserById(activeRealm, id) : null;
            if (user == null) {
                return UserMeta.EMPTY;
            }
            String link = user.getFederationLink();
            String fedId;
            String fedName;
            if (link == null || link.isBlank()) {
                fedId = LoginRecordFilter.LOCAL_FEDERATION;
                fedName = LOCAL_FEDERATION_LABEL;
            } else {
                fedId = link;
                fedName = federationNames != null ? federationNames.getOrDefault(link, link) : link;
            }
            return new UserMeta(user.getUsername(), fedId, fedName);
        });
    }

    private record ExportBatch(List<LoginRecordRepresentation> rows, Instant lastTime, Long lastId) {
    }

    private StreamingOutput createCsvStream(
            LoginRecordFilter filter,
            boolean includeUserColumns,
            int maxRows,
            String scopeLabel
    ) {
        // Resolve request-scoped metadata eagerly before returning StreamingOutput, because Quarkus/Keycloak
        // may close the request KeycloakSession before JAX-RS invokes StreamingOutput.write().
        KeycloakSessionFactory sessionFactory = session.getKeycloakSessionFactory();
        String realmId = realm != null ? realm.getId() : null;
        String realmName = realm != null ? realm.getName() : "?";
        String actor = resolveAdminActor();
        Map<String, String> federationNames = includeUserColumns ? loadFederationNameMap() : null;
        String filterDesc = filterSummary(
                filter.userId(), filter.federationId(), filter.ipAddress(), filter.countryCode(),
                filter.riskFlagMask() != null ? String.valueOf(filter.riskFlagMask()) : null,
                DeviceCookieHelper.formatHex(filter.deviceId()));

        return output -> {
            BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(output, StandardCharsets.UTF_8), 16 * 1024);
            writer.write(includeUserColumns ? REALM_CSV_HEADER : USER_CSV_HEADER);
            Map<String, UserMeta> userMetaCache = includeUserColumns ? new HashMap<>() : null;
            StringBuilder rowBuf = new StringBuilder(512);

            int written = 0;
            Instant cursorTime = null;
            Long cursorId = null;

            while (written < maxRows) {
                int batchLimit = Math.min(EXPORT_BATCH_SIZE, maxRows - written);
                final Instant batchCursorTime = cursorTime;
                final Long batchCursorId = cursorId;

                ExportBatch batch = sessionFactory != null
                        ? KeycloakModelUtils.runJobInTransactionWithResult(sessionFactory, txSession -> {
                            RealmModel txRealm = realmId != null ? txSession.realms().getRealm(realmId) : null;
                            return fetchExportBatch(txSession, txRealm, filter, batchCursorTime, batchCursorId,
                                    batchLimit, includeUserColumns, userMetaCache, federationNames);
                        })
                        : fetchExportBatch(session, realm, filter, batchCursorTime, batchCursorId,
                                batchLimit, includeUserColumns, userMetaCache, federationNames);

                if (batch.rows().isEmpty()) {
                    break;
                }
                for (LoginRecordRepresentation rep : batch.rows()) {
                    rowBuf.setLength(0);
                    appendCsvRow(rowBuf, rep, includeUserColumns);
                    writer.append(rowBuf);
                    written++;
                }
                cursorTime = batch.lastTime();
                cursorId = batch.lastId();
                writer.flush();
                if (batch.rows().size() < batchLimit) {
                    break;
                }
            }
            writer.flush();
            auditCsvExport(realmName, actor, scopeLabel, filterDesc, written);
        };
    }

    private ExportBatch fetchExportBatch(
            KeycloakSession activeSession,
            RealmModel activeRealm,
            LoginRecordFilter filter,
            Instant cursorTime,
            Long cursorId,
            int batchLimit,
            boolean includeUserColumns,
            Map<String, UserMeta> userMetaCache,
            Map<String, String> federationNames
    ) {
        LoginRecordRepository repo = activeSession.getProvider(LoginRecordRepository.class);
        List<LoginRecordEntity> entities = repo.findFilteredBatchAfter(filter, cursorTime, cursorId, batchLimit);
        if (entities.isEmpty()) {
            return new ExportBatch(List.of(), cursorTime, cursorId);
        }
        List<LoginRecordRepresentation> reps = new ArrayList<>(entities.size());
        for (LoginRecordEntity entity : entities) {
            reps.add(toRepresentation(
                    activeSession, activeRealm, entity, includeUserColumns, userMetaCache, federationNames, null, 0));
        }
        LoginRecordEntity last = entities.getLast();
        return new ExportBatch(reps, last.getTime(), last.getId());
    }

    private static void auditCsvExport(String realmName, String actor, String scopeLabel, String filterDesc, int rowsExported) {
        log.infof("GeoAware CSV export: realm=%s, actor=%s, scope=%s, rows=%d, filters=[%s]",
                realmName,
                actor,
                scopeLabel,
                rowsExported,
                filterDesc);
    }

    private String resolveAdminActor() {
        try {
            AdminAuth adminAuth = auth != null ? auth.adminAuth() : null;
            UserModel actor = adminAuth != null ? adminAuth.getUser() : null;
            if (actor != null) {
                return actor.getUsername() != null ? actor.getUsername() + " (" + actor.getId() + ")" : actor.getId();
            }
        } catch (Exception ignored) {
            // Best-effort actor resolution
        }
        return "unknown";
    }

    private static String filterSummary(String userId, String federationId, String ip, String cc, String riskFlag, String deviceId) {
        List<String> parts = new ArrayList<>(6);
        if (userId != null && !userId.isBlank()) parts.add("userId=" + userId);
        if (federationId != null && !federationId.isBlank()) parts.add("federationId=" + federationId);
        if (ip != null && !ip.isBlank()) parts.add("ip=" + ip);
        if (cc != null && !cc.isBlank()) parts.add("cc=" + cc);
        if (riskFlag != null && !riskFlag.isBlank()) parts.add("risk=" + riskFlag);
        if (deviceId != null && !deviceId.isBlank()) parts.add("deviceId=" + deviceId);
        return String.join(", ", parts);
    }

    private static void appendCsvRow(StringBuilder csv, LoginRecordRepresentation rep, boolean includeUserColumns) {
        String isoTimestamp = rep.timestamp() > 0 ? Instant.ofEpochMilli(rep.timestamp()).toString() : "";
        csv.append(rep.id() != null ? rep.id() : "").append(',');
        if (includeUserColumns) {
            csv.append(escapeCsv(rep.userId())).append(',')
                    .append(escapeCsv(rep.username())).append(',')
                    .append(escapeCsv(rep.federationName())).append(',');
        }
        csv.append(escapeCsv(isoTimestamp)).append(',')
                .append(escapeCsv(rep.ipAddress())).append(',')
                .append(escapeCsv(rep.countryCode())).append(',')
                .append(escapeCsv(rep.country())).append(',')
                .append(escapeCsv(rep.asn())).append(',')
                .append(escapeCsv(rep.asDomain())).append(',')
                .append(escapeCsv(rep.asName())).append(',')
                .append(rep.emailSent()).append(',')
                .append(escapeCsv(RiskFlags.toCsvString(rep.riskFlags()))).append(',')
                .append(escapeCsv(rep.deviceId())).append(',')
                .append(escapeCsv(rep.deviceBrowser())).append(',')
                .append(escapeCsv(rep.deviceOs())).append(',')
                .append(escapeCsv(rep.deviceOsVersion())).append(',')
                .append(escapeCsv(rep.deviceType())).append(',')
                .append(rep.deviceIsMobile() != null ? rep.deviceIsMobile() : "").append(',')
                .append(escapeCsv(rep.userAgent()))
                .append("\r\n");
    }

    static String escapeCsv(String value) {
        if (value == null) {
            return "";
        }
        String sanitized = value;
        if (!sanitized.isEmpty()) {
            char first = sanitized.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                sanitized = "'" + sanitized;
            }
        }
        boolean needsQuotes = sanitized.indexOf(',') >= 0
                || sanitized.indexOf('"') >= 0
                || sanitized.indexOf('\n') >= 0
                || sanitized.indexOf('\r') >= 0;
        if (!needsQuotes) {
            return sanitized;
        }
        return "\"" + sanitized.replace("\"", "\"\"") + "\"";
    }

    private static String safeSlug(String primary, String fallback) {
        String raw = primary != null && !primary.isBlank() ? primary : fallback;
        String safe = raw != null ? raw.replaceAll("[^a-zA-Z0-9._-]", "_") : "export";
        return safe.length() > 64 ? safe.substring(0, 64) : safe;
    }

    static String buildExportFilename(String prefix) {
        return prefix + "-" + LocalDate.now(ZoneOffset.UTC) + ".csv";
    }

    private LoginRecordFilter buildFilter(
            String userId,
            String realmId,
            String federationId,
            String ipAddress,
            String countryCode,
            String excludeCountryCode,
            String asnParam,
            String dateFromParam,
            String dateToParam,
            String search,
            Boolean emailSent,
            String riskFlagParam,
            String deviceIdParam
    ) {
        Long parsedAsn = null;
        if (asnParam != null && !asnParam.isBlank()) {
            parsedAsn = AsnEntity.parseAsn(asnParam);
            if (parsedAsn == null) {
                throw new BadRequestException("Invalid ASN parameter: " + asnParam);
            }
        }

        Integer riskFlagMask = null;
        if (riskFlagParam != null && !riskFlagParam.isBlank()) {
            riskFlagMask = RiskFlags.parseFilterMask(riskFlagParam);
            if (riskFlagMask == null) {
                throw new BadRequestException("Invalid riskFlag parameter: " + riskFlagParam);
            }
        }

        byte[] parsedDeviceId = null;
        if (deviceIdParam != null && !deviceIdParam.isBlank()) {
            parsedDeviceId = DeviceCookieHelper.parseHex(deviceIdParam);
            if (parsedDeviceId == null) {
                throw new BadRequestException("Invalid deviceId parameter (expected 32 hex characters): " + deviceIdParam);
            }
        }

        Instant dateFrom = parseInstant(dateFromParam, false);
        Instant dateTo = parseInstant(dateToParam, true);

        return LoginRecordFilter.builder()
                .userId(userId)
                .realmId(realmId)
                .federationId(federationId)
                .ipAddress(ipAddress)
                .countryCode(countryCode)
                .excludeCountryCode(excludeCountryCode)
                .asn(parsedAsn)
                .dateFrom(dateFrom)
                .dateTo(dateTo)
                .search(search)
                .emailSent(emailSent)
                .riskFlagMask(riskFlagMask)
                .deviceId(parsedDeviceId)
                .build();
    }

    static Instant parseInstant(String raw, boolean endOfDay) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String trimmed = raw.trim();
        try {
            if (trimmed.matches("^-?\\d+$")) {
                return Instant.ofEpochMilli(Long.parseLong(trimmed));
            }
            if (trimmed.length() == 10 && trimmed.charAt(4) == '-' && trimmed.charAt(7) == '-') {
                LocalDate date = LocalDate.parse(trimmed);
                return endOfDay
                        ? date.atTime(LocalTime.MAX).toInstant(ZoneOffset.UTC)
                        : date.atStartOfDay().toInstant(ZoneOffset.UTC);
            }
            return Instant.parse(trimmed);
        } catch (DateTimeParseException | NumberFormatException e) {
            throw new BadRequestException("Invalid date parameter: " + raw);
        }
    }
}
