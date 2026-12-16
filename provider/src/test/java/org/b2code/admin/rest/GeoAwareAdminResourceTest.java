package org.b2code.admin.rest;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.NotFoundException;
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

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class GeoAwareAdminResourceTest {

    @BeforeAll
    static void initJaxRsRuntimeDelegate() {
        RuntimeDelegate delegate = mock(RuntimeDelegate.class, withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
        when(delegate.createResponseBuilder()).thenAnswer(inv -> {
            Response.ResponseBuilder builder = mock(Response.ResponseBuilder.class,
                    withSettings().strictness(org.mockito.quality.Strictness.LENIENT).defaultAnswer(org.mockito.Answers.RETURNS_SELF));
            Response response = mock(Response.class, withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
            when(response.getStatus()).thenReturn(400);
            when(response.getStatusInfo()).thenReturn(Response.Status.BAD_REQUEST);
            when(builder.build()).thenReturn(response);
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
}
