package org.b2code.loginhistory;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.UriBuilder;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.common.ClientConnection;
import org.keycloak.common.util.Time;
import org.keycloak.events.Event;
import org.keycloak.http.HttpResponse;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;

/**
 * Manages the stateless, signed {@code GEOAWARE_DEVICE} browser-continuity cookie.
 *
 * <p>A single anonymous 128-bit random identifier is issued per browser (not per user),
 * preventing cookie accumulation on shared/lab PCs and avoiding user-ID leakage.
 */
@JBossLog
public final class DeviceCookieHelper {

    public static final String COOKIE_NAME = "GEOAWARE_DEVICE";
    public static final int DEVICE_ID_BYTES = 16;
    public static final int DEVICE_ID_HEX_LENGTH = DEVICE_ID_BYTES * 2;
    public static final int DEFAULT_COOKIE_DAYS = 90;
    public static final int DEFAULT_SHARED_DEVICE_USER_THRESHOLD = 2;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    public record CookieState(byte[] incomingDeviceId, byte[] effectiveDeviceId) {
        public static final CookieState NONE = new CookieState(null, null);
    }

    private DeviceCookieHelper() {
    }

    public static String formatHex(byte[] deviceId) {
        if (deviceId == null || deviceId.length != DEVICE_ID_BYTES) {
            return null;
        }
        return HEX.formatHex(deviceId);
    }

    public static byte[] parseHex(String hex) {
        if (hex == null) {
            return null;
        }
        String trimmed = hex.trim().toLowerCase(Locale.ROOT);
        if (trimmed.length() != DEVICE_ID_HEX_LENGTH) {
            return null;
        }
        try {
            byte[] bytes = HEX.parseHex(trimmed);
            return bytes.length == DEVICE_ID_BYTES ? bytes : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Read-only lookup of a valid, signed {@code GEOAWARE_DEVICE} cookie on the current HTTP request.
     * Never mints or modifies response cookies.
     */
    public static byte[] readDeviceId(KeycloakSession session) {
        GeoAwareDeviceToken token = readValidToken(session);
        return token != null ? parseHex(token.getDeviceId()) : null;
    }

    /**
     * Resolves an existing valid device cookie (refreshing its expiry once past half-life) or
     * mints a fresh one on browser login responses.
     *
     * <p>When freshly minted, {@link CookieState#incomingDeviceId()} is {@code null} (so the
     * current login is evaluated as an unrecognized browser) while
     * {@link CookieState#effectiveDeviceId()} carries the newly assigned ID to persist for future logins.
     */
    public static CookieState resolveOrIssue(KeycloakSession session, Event event, int cookieDays) {
        if (cookieDays <= 0 || session == null) {
            return CookieState.NONE;
        }
        if (!isBrowserLogin(session, event)) {
            return CookieState.NONE;
        }

        long ttlSeconds = (long) cookieDays * 86_400L;
        int maxAge = ttlSeconds > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) ttlSeconds;
        long now = Time.currentTime();

        GeoAwareDeviceToken existing = readValidToken(session);
        if (existing != null) {
            byte[] existingId = parseHex(existing.getDeviceId());
            if (existingId != null) {
                Long exp = existing.getExp();
                if (exp == null || (exp - now) < (ttlSeconds / 2L)) {
                    writeCookie(session, formatHex(existingId), now + ttlSeconds, maxAge);
                }
                return new CookieState(existingId, existingId);
            }
        }

        byte[] generated = new byte[DEVICE_ID_BYTES];
        SECURE_RANDOM.nextBytes(generated);
        String hexId = formatHex(generated);
        if (!writeCookie(session, hexId, now + ttlSeconds, maxAge)) {
            return CookieState.NONE;
        }
        return new CookieState(null, generated);
    }

    static boolean isBrowserLogin(KeycloakSession session, Event event) {
        if (session == null || session.getContext() == null) {
            return false;
        }
        KeycloakContext context = session.getContext();
        if (context.getRealm() == null || context.getHttpResponse() == null) {
            return false;
        }
        Map<String, String> details = event != null ? event.getDetails() : null;
        if (details != null) {
            String grantType = details.get("grant_type");
            if ("password".equalsIgnoreCase(grantType)
                    || "client_credentials".equalsIgnoreCase(grantType)
                    || "refresh_token".equalsIgnoreCase(grantType)) {
                return false;
            }
        }
        return true;
    }

    private static GeoAwareDeviceToken readValidToken(KeycloakSession session) {
        if (session == null || session.getContext() == null || session.tokens() == null) {
            return null;
        }
        HttpHeaders headers = session.getContext().getRequestHeaders();
        if (headers == null || headers.getCookies() == null) {
            return null;
        }
        Cookie cookie = headers.getCookies().get(COOKIE_NAME);
        if (cookie == null || cookie.getValue() == null || cookie.getValue().isBlank()) {
            return null;
        }
        try {
            GeoAwareDeviceToken decoded = session.tokens().decode(cookie.getValue(), GeoAwareDeviceToken.class);
            if (decoded == null || !GeoAwareDeviceToken.TOKEN_TYPE.equals(decoded.getType())) {
                return null;
            }
            if (decoded.getExp() != null && decoded.getExp() <= Time.currentTime()) {
                return null;
            }
            if (parseHex(decoded.getDeviceId()) == null) {
                return null;
            }
            return decoded;
        } catch (RuntimeException e) {
            log.debugf("Ignoring invalid %s cookie: %s", COOKIE_NAME, e.getMessage());
            return null;
        }
    }

    private static boolean writeCookie(KeycloakSession session, String hexDeviceId, long expSeconds, int maxAge) {
        try {
            KeycloakContext context = session.getContext();
            RealmModel realm = context != null ? context.getRealm() : null;
            HttpResponse response = context != null ? context.getHttpResponse() : null;
            if (realm == null || response == null || session.tokens() == null) {
                return false;
            }

            GeoAwareDeviceToken token = new GeoAwareDeviceToken(hexDeviceId, expSeconds);
            String encoded = session.tokens().encode(token);
            if (encoded == null || encoded.isBlank()) {
                return false;
            }

            String path = resolveRealmCookiePath(context, realm);
            ClientConnection connection = context.getConnection();
            boolean secure = connection != null
                    && realm.getSslRequired() != null
                    && realm.getSslRequired().isRequired(connection);
            // Match Keycloak's session cookies: SameSite=None when Secure so cross-site SAML HTTP-POST
            // bindings still carry the device cookie; SameSite=Lax on plain HTTP dev instances.
            NewCookie.SameSite sameSite = secure ? NewCookie.SameSite.NONE : NewCookie.SameSite.LAX;

            NewCookie cookie = new NewCookie.Builder(COOKIE_NAME)
                    .value(encoded)
                    .path(path)
                    .maxAge(maxAge)
                    .httpOnly(true)
                    .secure(secure)
                    .sameSite(sameSite)
                    .build();

            response.setCookieIfAbsent(cookie);
            return true;
        } catch (RuntimeException e) {
            log.debugf("Failed to issue %s cookie: %s", COOKIE_NAME, e.getMessage());
            return false;
        }
    }

    private static String resolveRealmCookiePath(KeycloakContext context, RealmModel realm) {
        KeycloakUriInfo uriInfo = context.getUri();
        if (uriInfo != null && uriInfo.getBaseUriBuilder() != null) {
            UriBuilder builder = uriInfo.getBaseUriBuilder();
            String path = builder.path("realms").path(realm.getName()).path("/").build().getPath();
            if (path != null && !path.isBlank()) {
                return path;
            }
        }
        return "/realms/" + realm.getName() + "/";
    }
}
