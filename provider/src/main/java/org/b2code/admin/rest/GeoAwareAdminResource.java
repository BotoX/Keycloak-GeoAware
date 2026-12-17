package org.b2code.admin.rest;

import jakarta.ws.rs.*;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import lombok.RequiredArgsConstructor;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.repository.LoginRecordFilter;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.b2code.risk.RiskFlags;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.storage.UserStorageProvider;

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

@RequiredArgsConstructor
public class GeoAwareAdminResource {

    public static final int DEFAULT_MAX = 20;
    public static final int MAX_PAGE_SIZE = 100;
    public static final int EXPORT_BATCH_SIZE = 1000;
    public static final int MAX_REALM_EXPORT_ROWS = 50_000;
    private static final String CSV_MEDIA_TYPE = "text/csv; charset=UTF-8";
    private static final String USER_CSV_HEADER =
            "id,timestamp,ipAddress,countryCode,country,asn,asDomain,asName,emailSent,riskFlags,"
                    + "deviceBrowser,deviceOs,deviceOsVersion,deviceType,deviceIsMobile,userAgent\r\n";
    private static final String LOCAL_FEDERATION_LABEL = "Local (non-federated)";
    private static final String REALM_CSV_HEADER =
            "id,userId,username,federation,timestamp,ipAddress,countryCode,country,asn,asDomain,asName,emailSent,riskFlags,"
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
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max
    ) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new NotFoundException("User not found");
        }
        auth.users().requireView(user);

        LoginRecordFilter filter = buildFilter(
                user.getId(), null, null, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag);
        return queryPage(filter, first, max, false, true);
    }

    @GET
    @Path("users/{userId}/summary")
    @Produces(MediaType.APPLICATION_JSON)
    public UserLoginSummaryRepresentation getUserSummary(@PathParam("userId") String userId) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new NotFoundException("User not found");
        }
        auth.users().requireView(user);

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
            @QueryParam("riskFlag") String riskFlag
    ) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new NotFoundException("User not found");
        }
        auth.users().requireView(user);

        LoginRecordFilter filter = buildFilter(
                user.getId(), null, null, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag);
        String csv = buildCsvExport(filter, false, Integer.MAX_VALUE);
        String filename = buildExportFilename("geoaware-logins-" + safeSlug(user.getUsername(), user.getId()));

        return Response.ok(csv.getBytes(StandardCharsets.UTF_8), CSV_MEDIA_TYPE)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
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
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max
    ) {
        auth.users().requireView();

        UserLookupResult resolved = resolveOptionalUserFilter(userId, username, federationId);
        if (resolved.notFound()) {
            return new LoginRecordPageRepresentation(List.of(), 0L, false);
        }

        LoginRecordFilter filter = buildFilter(
                resolved.userId(), realm.getId(), federationId, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag);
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
            @QueryParam("riskFlag") String riskFlag
    ) {
        auth.users().requireView();

        UserLookupResult resolved = resolveOptionalUserFilter(userId, username, federationId);
        String csv;
        if (resolved.notFound()) {
            csv = REALM_CSV_HEADER;
        } else {
            LoginRecordFilter filter = buildFilter(
                    resolved.userId(), realm.getId(), federationId, ipAddress, countryCode, excludeCountryCode, asn, dateFrom, dateTo, search, emailSent, riskFlag);
            csv = buildCsvExport(filter, true, MAX_REALM_EXPORT_ROWS);
        }
        String filename = buildExportFilename("geoaware-realm-" + safeSlug(realm.getName(), "realm"));

        return Response.ok(csv.getBytes(StandardCharsets.UTF_8), CSV_MEDIA_TYPE)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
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
        int clampedFirst = Math.max(0, first);
        int clampedMax = max <= 0 ? DEFAULT_MAX : Math.min(max, MAX_PAGE_SIZE);

        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        Map<String, UserMeta> userMetaCache = includeUserMeta ? new HashMap<>() : null;
        Map<String, String> federationNames = includeUserMeta ? loadFederationNameMap() : null;

        if (computeTotal) {
            List<LoginRecordRepresentation> items = repository.findFiltered(filter, clampedFirst, clampedMax)
                    .stream()
                    .map(entity -> toRepresentation(entity, includeUserMeta, userMetaCache, federationNames))
                    .toList();
            long total = repository.countFiltered(filter);
            boolean hasMore = clampedFirst + items.size() < total;
            return new LoginRecordPageRepresentation(items, total, hasMore);
        }

        // Fetch max + 1 rows to determine whether a next page exists without running COUNT(*) over millions of rows
        List<LoginRecordEntity> fetched = repository.findFiltered(filter, clampedFirst, clampedMax + 1);
        boolean hasMore = fetched.size() > clampedMax;
        List<LoginRecordEntity> pageEntities = hasMore ? fetched.subList(0, clampedMax) : fetched;
        List<LoginRecordRepresentation> items = pageEntities.stream()
                .map(entity -> toRepresentation(entity, includeUserMeta, userMetaCache, federationNames))
                .toList();
        return new LoginRecordPageRepresentation(items, null, hasMore);
    }

    private LoginRecordRepresentation toRepresentation(
            LoginRecordEntity entity,
            boolean includeUserMeta,
            Map<String, UserMeta> userMetaCache,
            Map<String, String> federationNames
    ) {
        if (!includeUserMeta) {
            return LoginRecordRepresentation.fromEntity(entity);
        }
        UserMeta meta = resolveUserMetaCached(entity.getUserId(), userMetaCache, federationNames);
        return LoginRecordRepresentation.fromEntity(entity, meta.username(), meta.federationId(), meta.federationName());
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
            String userId,
            Map<String, UserMeta> cache,
            Map<String, String> federationNames
    ) {
        if (userId == null) {
            return UserMeta.EMPTY;
        }
        return cache.computeIfAbsent(userId, id -> {
            UserModel user = session.users().getUserById(realm, id);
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

    private String buildCsvExport(LoginRecordFilter filter, boolean includeUserColumns, int maxRows) {
        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        StringBuilder csv = new StringBuilder(includeUserColumns ? REALM_CSV_HEADER : USER_CSV_HEADER);
        Map<String, UserMeta> userMetaCache = includeUserColumns ? new HashMap<>() : null;
        Map<String, String> federationNames = includeUserColumns ? loadFederationNameMap() : null;
        int offset = 0;

        while (offset < maxRows) {
            int batchLimit = Math.min(EXPORT_BATCH_SIZE, maxRows - offset);
            List<LoginRecordEntity> batch = repository.findFiltered(filter, offset, batchLimit);
            if (batch.isEmpty()) {
                break;
            }
            for (LoginRecordEntity entity : batch) {
                appendCsvRow(csv, toRepresentation(entity, includeUserColumns, userMetaCache, federationNames), includeUserColumns);
            }
            if (batch.size() < batchLimit) {
                break;
            }
            offset += batch.size();
        }
        return csv.toString();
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
            String riskFlagParam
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
