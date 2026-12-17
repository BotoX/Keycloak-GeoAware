package org.b2code.admin.rest;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.RuntimeDelegate;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.b2code.persistence.repository.LoginRecordFilter;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.UserPermissionEvaluator;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class GeoAwareAdminResourceTest {

    @BeforeAll
    static void initJaxRsRuntimeDelegate() {
        RuntimeDelegate delegate = mock(RuntimeDelegate.class, withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
        when(delegate.createResponseBuilder()).thenAnswer(inv -> {
            AtomicInteger status = new AtomicInteger(200);
            AtomicReference<Object> entity = new AtomicReference<>();
            MultivaluedMap<String, Object> headers = new MultivaluedHashMap<>();

            Response.ResponseBuilder builder = mock(Response.ResponseBuilder.class,
                    withSettings().strictness(org.mockito.quality.Strictness.LENIENT).defaultAnswer(org.mockito.Answers.RETURNS_SELF));
            when(builder.status(anyInt())).thenAnswer(i -> {
                status.set(i.getArgument(0));
                return builder;
            });
            when(builder.status(any(Response.StatusType.class))).thenAnswer(i -> {
                Response.StatusType st = i.getArgument(0);
                status.set(st.getStatusCode());
                return builder;
            });
            when(builder.entity(any())).thenAnswer(i -> {
                entity.set(i.getArgument(0));
                return builder;
            });
            when(builder.header(anyString(), any())).thenAnswer(i -> {
                headers.add(i.getArgument(0), i.getArgument(1));
                return builder;
            });
            when(builder.build()).thenAnswer(i -> {
                Response response = mock(Response.class, withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
                int code = status.get();
                Response.Status statusEnum = Response.Status.fromStatusCode(code);
                when(response.getStatus()).thenReturn(code);
                when(response.getStatusInfo()).thenReturn(statusEnum != null ? statusEnum : Response.Status.OK);
                when(response.getEntity()).thenReturn(entity.get());
                when(response.getHeaders()).thenReturn(headers);
                when(response.getHeaderString(anyString())).thenAnswer(hInv -> {
                    Object val = headers.getFirst(hInv.getArgument(0));
                    return val != null ? val.toString() : null;
                });
                return response;
            });
            return builder;
        });
        RuntimeDelegate.setInstance(delegate);
    }

    @AfterAll
    static void clearJaxRsRuntimeDelegate() {
        RuntimeDelegate.setInstance(null);
    }

    @Mock private KeycloakSession session;
    @Mock private RealmModel realm;
    @Mock private UserProvider userProvider;
    @Mock private UserModel user;
    @Mock private AdminPermissionEvaluator auth;
    @Mock private UserPermissionEvaluator userAuth;
    @Mock private LoginRecordRepository repository;

    @Test
    void returnsPaginatedUserLoginsAndEnforcesPermissions() {
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "user-1")).thenReturn(user);
        when(user.getId()).thenReturn("user-1");
        when(auth.users()).thenReturn(userAuth);
        when(session.getProvider(LoginRecordRepository.class)).thenReturn(repository);

        LoginRecordEntity entity = LoginRecordEntity.builder()
                .id(7L)
                .userId("user-1")
                .time(Instant.parse("2026-12-16T20:00:00Z"))
                .ipAddress("143.50.1.2")
                .countryCode("AT")
                .asn(AsnEntity.builder().asn(1205L).asDomain("uni-graz.at").asName("University of Graz").build())
                .userAgent(UserAgentEntity.builder()
                        .id(3)
                        .userAgent("Mozilla/5.0 Chrome/130")
                        .os("Windows")
                        .osVersion("10")
                        .browser("Chrome/130")
                        .deviceType("Other")
                        .mobile(false)
                        .build())
                .emailSent(true)
                .build();

        when(repository.findFiltered(any(), eq(0), eq(100))).thenReturn(List.of(entity));
        when(repository.countFiltered(any())).thenReturn(1L);

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        LoginRecordPageRepresentation page = resource.getUserLogins(
                "user-1", "143.50.", "at", "AS1205", "2026-12-01", "2026-12-16", "graz", true, -5, 500);

        verify(userAuth).requireView(user);

        ArgumentCaptor<LoginRecordFilter> filterCaptor = ArgumentCaptor.forClass(LoginRecordFilter.class);
        verify(repository).findFiltered(filterCaptor.capture(), eq(0), eq(100));
        LoginRecordFilter captured = filterCaptor.getValue();
        assertEquals("user-1", captured.userId());
        assertEquals("143.50.", captured.ipAddress());
        assertEquals("at", captured.countryCode());
        assertEquals(1205L, captured.asn());
        assertEquals(Instant.parse("2026-12-01T00:00:00Z"), captured.dateFrom());
        assertEquals(Instant.parse("2026-12-16T23:59:59.999999999Z"), captured.dateTo());
        assertEquals(Boolean.TRUE, captured.emailSent());

        assertEquals(1L, page.total());
        assertEquals(1, page.items().size());
        LoginRecordRepresentation rep = page.items().getFirst();
        assertEquals(7L, rep.id());
        assertEquals("Austria", rep.country());
        assertEquals("AS1205", rep.asn());
        assertEquals("University of Graz", rep.asName());
        assertEquals("Mozilla/5.0 Chrome/130", rep.userAgent());
        assertTrue(rep.emailSent());
    }

    @Test
    void throws404WhenUserMissingInRealm() {
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "missing")).thenReturn(null);

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        assertThrows(NotFoundException.class, () ->
                resource.getUserLogins("missing", null, null, null, null, null, null, null, 0, 10));
    }

    @Test
    void rejectsInvalidAsnOrDateWithBadRequest() {
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "user-1")).thenReturn(user);
        when(auth.users()).thenReturn(userAuth);

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        assertThrows(BadRequestException.class, () ->
                resource.getUserLogins("user-1", null, null, "INVALID", null, null, null, null, 0, 10));
        assertThrows(BadRequestException.class, () ->
                resource.getUserLogins("user-1", null, null, null, "not-a-date", null, null, null, 0, 10));
    }

    @Test
    void exportsAllMatchingUserLoginsAcrossBatchesAsEscapedCsv() {
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "user-1")).thenReturn(user);
        when(user.getId()).thenReturn("user-1");
        when(user.getUsername()).thenReturn("jane.doe@uni-graz.at");
        when(auth.users()).thenReturn(userAuth);
        when(session.getProvider(LoginRecordRepository.class)).thenReturn(repository);

        LoginRecordEntity first = LoginRecordEntity.builder()
                .id(10L)
                .userId("user-1")
                .time(Instant.parse("2026-12-16T20:00:00Z"))
                .ipAddress("143.50.1.2")
                .countryCode("AT")
                .asn(AsnEntity.builder().asn(1205L).asDomain("uni-graz.at").asName("University, \"Graz\"").build())
                .userAgent(UserAgentEntity.builder()
                        .id(3)
                        .userAgent("=HYPERLINK(\"https://evil.example\")")
                        .os("Windows")
                        .osVersion("10")
                        .browser("Chrome/130")
                        .deviceType("Other")
                        .mobile(false)
                        .build())
                .emailSent(true)
                .build();

        LoginRecordEntity second = LoginRecordEntity.builder()
                .id(11L)
                .userId("user-1")
                .time(Instant.parse("2026-12-16T21:00:00Z"))
                .ipAddress("89.47.191.6")
                .countryCode("SE")
                .emailSent(false)
                .build();

        // Simulate a full first batch followed by a partial second batch
        List<LoginRecordEntity> fullBatch = Collections.nCopies(GeoAwareAdminResource.EXPORT_BATCH_SIZE, first);
        when(repository.findFiltered(any(), eq(0), eq(GeoAwareAdminResource.EXPORT_BATCH_SIZE))).thenReturn(fullBatch);
        when(repository.findFiltered(any(), eq(GeoAwareAdminResource.EXPORT_BATCH_SIZE), eq(GeoAwareAdminResource.EXPORT_BATCH_SIZE)))
                .thenReturn(List.of(second));

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        Response response = resource.exportUserLogins("user-1", null, null, null, null, null, null, null);

        verify(userAuth).requireView(user);
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeaderString(HttpHeaders.CACHE_CONTROL));
        String contentDisposition = response.getHeaderString(HttpHeaders.CONTENT_DISPOSITION);
        assertNotNull(contentDisposition);
        assertTrue(contentDisposition.startsWith("attachment; filename=\"geoaware-logins-jane.doe_uni-graz.at-"));
        assertTrue(contentDisposition.endsWith(".csv\""));

        String csv = new String((byte[]) response.getEntity(), StandardCharsets.UTF_8);
        String[] lines = csv.split("\r\n");
        assertEquals(1 + GeoAwareAdminResource.EXPORT_BATCH_SIZE + 1, lines.length);
        assertEquals("id,timestamp,ipAddress,countryCode,country,asn,asDomain,asName,emailSent,deviceBrowser,deviceOs,deviceOsVersion,deviceType,deviceIsMobile,userAgent", lines[0]);
        assertEquals("10,2026-12-16T20:00:00Z,143.50.1.2,AT,Austria,AS1205,uni-graz.at,\"University, \"\"Graz\"\"\",true,Chrome/130,Windows,10,Other,false,\"'=HYPERLINK(\"\"https://evil.example\"\")\"", lines[1]);
        assertEquals("11,2026-12-16T21:00:00Z,89.47.191.6,SE,Sweden,,,,false,,,,,,", lines[lines.length - 1]);
    }
}
