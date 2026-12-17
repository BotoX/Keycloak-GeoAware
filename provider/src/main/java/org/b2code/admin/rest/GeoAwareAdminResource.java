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
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.List;

@RequiredArgsConstructor
public class GeoAwareAdminResource {

    public static final int DEFAULT_MAX = 20;
    public static final int MAX_PAGE_SIZE = 100;
    public static final int EXPORT_BATCH_SIZE = 1000;
    private static final String CSV_MEDIA_TYPE = "text/csv; charset=UTF-8";
    private static final String CSV_HEADER =
            "id,timestamp,ipAddress,countryCode,country,asn,asDomain,asName,emailSent,"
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
            @QueryParam("asn") String asn,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("search") String search,
            @QueryParam("emailSent") Boolean emailSent,
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max
    ) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new NotFoundException("User not found");
        }
        auth.users().requireView(user);

        LoginRecordFilter filter = buildFilter(user.getId(), null, ipAddress, countryCode, asn, dateFrom, dateTo, search, emailSent);
        return queryPage(filter, first, max);
    }

    @GET
    @Path("users/{userId}/logins/export")
    @Produces(CSV_MEDIA_TYPE)
    public Response exportUserLogins(
            @PathParam("userId") String userId,
            @QueryParam("ipAddress") String ipAddress,
            @QueryParam("countryCode") String countryCode,
            @QueryParam("asn") String asn,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("search") String search,
            @QueryParam("emailSent") Boolean emailSent
    ) {
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new NotFoundException("User not found");
        }
        auth.users().requireView(user);

        LoginRecordFilter filter = buildFilter(user.getId(), null, ipAddress, countryCode, asn, dateFrom, dateTo, search, emailSent);
        String csv = buildCsvExport(filter);
        String filename = buildExportFilename(user);

        return Response.ok(csv.getBytes(StandardCharsets.UTF_8), CSV_MEDIA_TYPE)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    @GET
    @Path("logins")
    @Produces(MediaType.APPLICATION_JSON)
    public LoginRecordPageRepresentation getRealmLogins(
            @QueryParam("userId") String userId,
            @QueryParam("ipAddress") String ipAddress,
            @QueryParam("countryCode") String countryCode,
            @QueryParam("asn") String asn,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("search") String search,
            @QueryParam("emailSent") Boolean emailSent,
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max
    ) {
        auth.users().requireView();

        String resolvedUserId = null;
        if (userId != null && !userId.isBlank()) {
            UserModel user = session.users().getUserById(realm, userId.trim());
            if (user == null) {
                return new LoginRecordPageRepresentation(List.of(), 0L);
            }
            auth.users().requireView(user);
            resolvedUserId = user.getId();
        }

        LoginRecordFilter filter = buildFilter(resolvedUserId, realm.getId(), ipAddress, countryCode, asn, dateFrom, dateTo, search, emailSent);
        return queryPage(filter, first, max);
    }

    private LoginRecordPageRepresentation queryPage(LoginRecordFilter filter, int first, int max) {
        int clampedFirst = Math.max(0, first);
        int clampedMax = max <= 0 ? DEFAULT_MAX : Math.min(max, MAX_PAGE_SIZE);

        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        List<LoginRecordRepresentation> items = repository.findFiltered(filter, clampedFirst, clampedMax)
                .stream()
                .map(LoginRecordRepresentation::fromEntity)
                .toList();
        long total = repository.countFiltered(filter);
        return new LoginRecordPageRepresentation(items, total);
    }

    private String buildCsvExport(LoginRecordFilter filter) {
        LoginRecordRepository repository = session.getProvider(LoginRecordRepository.class);
        StringBuilder csv = new StringBuilder(CSV_HEADER);
        int offset = 0;

        while (true) {
            List<LoginRecordEntity> batch = repository.findFiltered(filter, offset, EXPORT_BATCH_SIZE);
            if (batch.isEmpty()) {
                break;
            }
            for (LoginRecordEntity entity : batch) {
                appendCsvRow(csv, LoginRecordRepresentation.fromEntity(entity));
            }
            if (batch.size() < EXPORT_BATCH_SIZE) {
                break;
            }
            offset += batch.size();
        }
        return csv.toString();
    }

    private static void appendCsvRow(StringBuilder csv, LoginRecordRepresentation rep) {
        String isoTimestamp = rep.timestamp() > 0 ? Instant.ofEpochMilli(rep.timestamp()).toString() : "";
        csv.append(rep.id() != null ? rep.id() : "").append(',')
                .append(escapeCsv(isoTimestamp)).append(',')
                .append(escapeCsv(rep.ipAddress())).append(',')
                .append(escapeCsv(rep.countryCode())).append(',')
                .append(escapeCsv(rep.country())).append(',')
                .append(escapeCsv(rep.asn())).append(',')
                .append(escapeCsv(rep.asDomain())).append(',')
                .append(escapeCsv(rep.asName())).append(',')
                .append(rep.emailSent()).append(',')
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

    static String buildExportFilename(UserModel user) {
        String raw = user.getUsername() != null && !user.getUsername().isBlank()
                ? user.getUsername()
                : user.getId();
        String safe = raw != null ? raw.replaceAll("[^a-zA-Z0-9._-]", "_") : "user";
        if (safe.length() > 64) {
            safe = safe.substring(0, 64);
        }
        return "geoaware-logins-" + safe + "-" + LocalDate.now(ZoneOffset.UTC) + ".csv";
    }

    private LoginRecordFilter buildFilter(
            String userId,
            String realmId,
            String ipAddress,
            String countryCode,
            String asnParam,
            String dateFromParam,
            String dateToParam,
            String search,
            Boolean emailSent
    ) {
        Long parsedAsn = null;
        if (asnParam != null && !asnParam.isBlank()) {
            parsedAsn = AsnEntity.parseAsn(asnParam);
            if (parsedAsn == null) {
                throw new BadRequestException("Invalid ASN parameter: " + asnParam);
            }
        }

        Instant dateFrom = parseInstant(dateFromParam, false);
        Instant dateTo = parseInstant(dateToParam, true);

        return LoginRecordFilter.builder()
                .userId(userId)
                .realmId(realmId)
                .ipAddress(ipAddress)
                .countryCode(countryCode)
                .asn(parsedAsn)
                .dateFrom(dateFrom)
                .dateTo(dateTo)
                .search(search)
                .emailSent(emailSent)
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
