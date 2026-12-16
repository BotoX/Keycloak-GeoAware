package org.b2code.admin.rest;

import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import lombok.RequiredArgsConstructor;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.repository.LoginRecordFilter;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.List;

@RequiredArgsConstructor
public class GeoAwareAdminResource {

    public static final int DEFAULT_MAX = 10;
    public static final int MAX_PAGE_SIZE = 100;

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
            @QueryParam("max") @DefaultValue("10") int max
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
            @QueryParam("max") @DefaultValue("10") int max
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
