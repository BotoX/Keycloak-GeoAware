package org.b2code.admin.rest;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.StreamingOutput;
import jakarta.ws.rs.ext.RuntimeDelegate;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.b2code.persistence.repository.LoginRecordFilter;
import org.b2code.persistence.repository.LoginRecordRepository;
import org.b2code.persistence.repository.UserLoginSummary;
import org.b2code.risk.RiskFlags;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.UserPermissionEvaluator;
import org.keycloak.storage.UserStorageProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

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
                .riskFlags(RiskFlags.IMPOSSIBLE_TRAVEL | RiskFlags.HOSTING)
                .build();

        when(repository.findFiltered(any(), eq(0), eq(100))).thenReturn(List.of(entity));
        when(repository.countFiltered(any())).thenReturn(1L);

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        LoginRecordPageRepresentation page = resource.getUserLogins(
                "user-1", "143.50.", "at", null, "AS1205", "2026-12-01", "2026-12-16", "graz", true, "IMPOSSIBLE_TRAVEL", -5, 500);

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
        assertEquals(RiskFlags.IMPOSSIBLE_TRAVEL, captured.riskFlagMask());

        assertEquals(1L, page.total());
        assertEquals(1, page.items().size());
        LoginRecordRepresentation rep = page.items().getFirst();
        assertEquals(7L, rep.id());
        assertEquals("Austria", rep.country());
        assertEquals("AS1205", rep.asn());
        assertEquals("University of Graz", rep.asName());
        assertEquals("Mozilla/5.0 Chrome/130", rep.userAgent());
        assertTrue(rep.emailSent());
        assertEquals(List.of("IMPOSSIBLE_TRAVEL", "HOSTING"), rep.riskFlagNames());
    }

    @Test
    void throws404WhenUserMissingInRealmAfterCheckingQueryPermission() {
        when(auth.users()).thenReturn(userAuth);
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "missing")).thenReturn(null);

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        assertThrows(NotFoundException.class, () ->
                resource.getUserLogins("missing", null, null, null, null, null, null, null, null, null, 0, 10));
        verify(userAuth).requireQuery();
    }

    @Test
    void deniesUnauthorizedAdminBeforeCheckingUserExistence() {
        when(auth.users()).thenReturn(userAuth);
        doThrow(new jakarta.ws.rs.ForbiddenException("Denied")).when(userAuth).requireQuery();

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        assertThrows(jakarta.ws.rs.ForbiddenException.class, () ->
                resource.getUserLogins("missing", null, null, null, null, null, null, null, null, null, 0, 10));
        verifyNoInteractions(userProvider);
    }

    @Test
    void rejectsInvalidAsnDateOrRiskFlagWithBadRequest() {
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "user-1")).thenReturn(user);
        when(auth.users()).thenReturn(userAuth);

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        assertThrows(BadRequestException.class, () ->
                resource.getUserLogins("user-1", null, null, null, "INVALID", null, null, null, null, null, 0, 10));
        assertThrows(BadRequestException.class, () ->
                resource.getUserLogins("user-1", null, null, null, null, "not-a-date", null, null, null, null, 0, 10));
        assertThrows(BadRequestException.class, () ->
                resource.getUserLogins("user-1", null, null, null, null, null, null, null, null, "BOGUS_FLAG", 0, 10));
    }

    @Test
    void exportsAllMatchingUserLoginsAcrossBatchesAsEscapedCsv() throws Exception {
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
                .riskFlags(RiskFlags.VPN | RiskFlags.HOSTING)
                .build();

        LoginRecordEntity second = LoginRecordEntity.builder()
                .id(11L)
                .userId("user-1")
                .time(Instant.parse("2026-12-16T21:00:00Z"))
                .ipAddress("89.47.191.6")
                .countryCode("SE")
                .emailSent(false)
                .riskFlags(RiskFlags.NONE)
                .build();

        // Simulate a full first batch followed by a partial second batch using keyset cursor
        List<LoginRecordEntity> fullBatch = Collections.nCopies(GeoAwareAdminResource.EXPORT_BATCH_SIZE, first);
        when(repository.findFilteredBatchAfter(any(), isNull(), isNull(), eq(GeoAwareAdminResource.EXPORT_BATCH_SIZE)))
                .thenReturn(fullBatch);
        when(repository.findFilteredBatchAfter(any(), eq(first.getTime()), eq(first.getId()), eq(GeoAwareAdminResource.EXPORT_BATCH_SIZE)))
                .thenReturn(List.of(second));

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        Response response = resource.exportUserLogins("user-1", null, null, null, null, null, null, null, null, null);

        verify(userAuth).requireQuery();
        verify(userAuth).requireView(user);
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeaderString(HttpHeaders.CACHE_CONTROL));
        assertEquals("nosniff", response.getHeaderString("X-Content-Type-Options"));
        String contentDisposition = response.getHeaderString(HttpHeaders.CONTENT_DISPOSITION);
        assertNotNull(contentDisposition);
        assertTrue(contentDisposition.startsWith("attachment; filename=\"geoaware-logins-jane.doe_uni-graz.at-"));
        assertTrue(contentDisposition.endsWith(".csv\""));

        String csv = readStreamingCsv(response);
        String[] lines = csv.split("\r\n");
        assertEquals(1 + GeoAwareAdminResource.EXPORT_BATCH_SIZE + 1, lines.length);
        assertEquals("id,timestamp,ipAddress,countryCode,country,asn,asDomain,asName,emailSent,riskFlags,deviceBrowser,deviceOs,deviceOsVersion,deviceType,deviceIsMobile,userAgent", lines[0]);
        assertEquals("10,2026-12-16T20:00:00Z,143.50.1.2,AT,Austria,AS1205,uni-graz.at,\"University, \"\"Graz\"\"\",true,VPN;HOSTING,Chrome/130,Windows,10,Other,false,\"'=HYPERLINK(\"\"https://evil.example\"\")\"", lines[1]);
        assertEquals("11,2026-12-16T21:00:00Z,89.47.191.6,SE,Sweden,,,,false,,,,,,,", lines[lines.length - 1]);
    }

    @Test
    void returnsUserSummaryAndResolvesRealmLoginsWithUsernames() throws Exception {
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "user-1")).thenReturn(user);
        when(userProvider.getUserByUsername(realm, "jdoe")).thenReturn(user);
        when(user.getId()).thenReturn("user-1");
        when(user.getUsername()).thenReturn("jdoe");
        when(user.getFederationLink()).thenReturn("fed-pers");
        when(realm.getId()).thenReturn("UniGraz");
        when(realm.getName()).thenReturn("UniGraz");
        ComponentModel persComp = new ComponentModel();
        persComp.setId("fed-pers");
        persComp.setName("pers.ad.uni-graz.at");
        persComp.setProviderId("ldap");
        ComponentModel studComp = new ComponentModel();
        studComp.setId("fed-stud");
        studComp.setName("stud.ad.uni-graz.at");
        studComp.setProviderId("ldap");
        when(realm.getStorageProviders(UserStorageProvider.class)).thenAnswer(inv -> Stream.of(studComp, persComp));
        when(auth.users()).thenReturn(userAuth);
        when(session.getProvider(LoginRecordRepository.class)).thenReturn(repository);

        when(repository.summarizeUser("user-1")).thenReturn(
                new UserLoginSummary(12L, 2L, 1L, 3L, 1L, 0L, List.of("AT", "US")));

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);

        // Federation list sorted alphabetically + Local appended last
        List<UserFederationRepresentation> feds = resource.getUserFederations();
        assertEquals(3, feds.size());
        assertEquals("pers.ad.uni-graz.at", feds.get(0).name());
        assertEquals("stud.ad.uni-graz.at", feds.get(1).name());
        assertEquals(LoginRecordFilter.LOCAL_FEDERATION, feds.get(2).id());

        UserLoginSummaryRepresentation summary = resource.getUserSummary("user-1");
        assertEquals(12L, summary.totalLogins());
        assertEquals(1L, summary.impossibleTravelCount());
        assertEquals(List.of("AT", "US"), summary.countries());

        LoginRecordEntity row = LoginRecordEntity.builder()
                .id(99L)
                .userId("user-1")
                .time(Instant.parse("2026-12-16T22:00:00Z"))
                .ipAddress("73.15.20.1")
                .countryCode("US")
                .riskFlags(RiskFlags.IMPOSSIBLE_TRAVEL)
                .build();
        when(repository.findFiltered(any(), eq(0), eq(20))).thenReturn(List.of(row));
        when(repository.countFiltered(any())).thenReturn(1L);

        LoginRecordPageRepresentation realmPage = resource.getRealmLogins(
                null, "jdoe", "fed-pers", null, null, "AT", null, null, null, null, null, "IMPOSSIBLE_TRAVEL", 0, 20);
        assertEquals(1L, realmPage.total());
        assertEquals("jdoe", realmPage.items().getFirst().username());
        assertEquals("fed-pers", realmPage.items().getFirst().federationId());
        assertEquals("pers.ad.uni-graz.at", realmPage.items().getFirst().federationName());
        assertEquals(List.of("IMPOSSIBLE_TRAVEL"), realmPage.items().getFirst().riskFlagNames());

        // Mismatched federation for resolved user returns empty without querying DB
        LoginRecordPageRepresentation mismatch = resource.getRealmLogins(
                null, "jdoe", "fed-stud", null, null, null, null, null, null, null, null, null, 0, 20);
        assertEquals(0L, mismatch.total());
        assertTrue(mismatch.items().isEmpty());

        when(repository.findFilteredBatchAfter(any(), isNull(), isNull(), eq(GeoAwareAdminResource.EXPORT_BATCH_SIZE)))
                .thenReturn(List.of(row));
        Response realmCsvResp = resource.exportRealmLogins(
                null, "jdoe", "fed-pers", null, null, "AT", null, null, null, null, null, "IMPOSSIBLE_TRAVEL");
        assertEquals(200, realmCsvResp.getStatus());
        assertEquals("nosniff", realmCsvResp.getHeaderString("X-Content-Type-Options"));
        String realmCsv = readStreamingCsv(realmCsvResp);
        assertTrue(realmCsv.startsWith("id,userId,username,federation,timestamp,"));
        assertTrue(realmCsv.contains("99,user-1,jdoe,pers.ad.uni-graz.at,2026-12-16T22:00:00Z,73.15.20.1,US,United States,,,,false,IMPOSSIBLE_TRAVEL,"));
    }

    private static String readStreamingCsv(Response response) throws Exception {
        Object entity = response.getEntity();
        assertInstanceOf(StreamingOutput.class, entity);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ((StreamingOutput) entity).write(out);
        return out.toString(StandardCharsets.UTF_8);
    }

    @Test
    void realmQueryWithoutUserFilterSkipsCountAndUsesHasMorePagination() {
        when(realm.getId()).thenReturn("UniGraz");
        when(realm.getStorageProviders(UserStorageProvider.class)).thenAnswer(inv -> Stream.empty());
        when(auth.users()).thenReturn(userAuth);
        when(session.users()).thenReturn(userProvider);
        when(userProvider.getUserById(realm, "user-1")).thenReturn(user);
        when(user.getUsername()).thenReturn("jdoe");
        when(user.getFederationLink()).thenReturn(null);
        when(session.getProvider(LoginRecordRepository.class)).thenReturn(repository);

        LoginRecordEntity row = LoginRecordEntity.builder()
                .id(1L)
                .userId("user-1")
                .time(Instant.parse("2026-12-16T22:00:00Z"))
                .ipAddress("143.50.1.1")
                .countryCode("AT")
                .build();
        // Return max + 1 = 3 rows when max = 2
        when(repository.findFiltered(any(), eq(0), eq(3))).thenReturn(List.of(row, row, row));

        GeoAwareAdminResource resource = new GeoAwareAdminResource(session, realm, auth);
        LoginRecordPageRepresentation page = resource.getRealmLogins(
                null, null, null, null, null, null, null, null, null, null, null, null, 0, 2);

        assertEquals(2, page.items().size());
        assertEquals(LoginRecordFilter.LOCAL_FEDERATION, page.items().getFirst().federationId());
        assertEquals("Local (non-federated)", page.items().getFirst().federationName());
        assertNull(page.total());
        assertTrue(page.hasMore());
        verify(repository, never()).countFiltered(any());
    }
}
