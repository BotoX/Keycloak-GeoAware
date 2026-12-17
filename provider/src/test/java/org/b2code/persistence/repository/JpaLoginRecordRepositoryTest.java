package org.b2code.persistence.repository;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.loginhistory.DeviceCookieHelper;
import org.b2code.loginhistory.SharedDevicePolicy;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.b2code.risk.NetworkClassification;
import org.b2code.risk.NetworkIntelProvider;
import org.b2code.risk.RiskFlags;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.account.DeviceRepresentation;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JpaLoginRecordRepositoryTest {

    private static final String JDBC_URL = "jdbc:h2:mem:geoaware_test;MODE=MariaDB;DATABASE_TO_UPPER=TRUE;NON_KEYWORDS=VALUE;DB_CLOSE_DELAY=-1";
    private static final String DB_USER = "sa";
    private static final String DB_PASS = "";

    private EntityManagerFactory emf;
    private EntityManager em;
    private JpaLoginRecordRepository repository;

    @Entity(name = "UserEntity")
    @Table(name = "USER_ENTITY")
    public static class TestUserEntity {
        @Id
        @Column(name = "ID", length = 36, nullable = false)
        public String id;

        @Column(name = "USERNAME", length = 255)
        public String username;

        @Column(name = "REALM_ID", length = 255)
        public String realmId;

        @Column(name = "FEDERATION_LINK", length = 255)
        public String federationLink;
    }

    @Entity(name = "UserAttributeEntity")
    @Table(name = "USER_ATTRIBUTE")
    public static class TestUserAttributeEntity {
        @Id
        @Column(name = "ID", length = 36, nullable = false)
        public String id;

        @ManyToOne
        @JoinColumn(name = "USER_ID", nullable = false)
        public TestUserEntity user;

        @Column(name = "NAME", length = 255, nullable = false)
        public String name;

        @Column(name = "VALUE", length = 255)
        public String value;
    }

    @BeforeEach
    void setUp() throws Exception {
        try (Connection conn = DriverManager.getConnection(JDBC_URL, DB_USER, DB_PASS);
             Statement st = conn.createStatement()) {
            st.execute("DROP ALL OBJECTS");
            st.execute("CREATE TABLE USER_ENTITY (ID VARCHAR(36) NOT NULL PRIMARY KEY, USERNAME VARCHAR(255), REALM_ID VARCHAR(255), FEDERATION_LINK VARCHAR(255))");
            st.execute("CREATE TABLE USER_ATTRIBUTE (ID VARCHAR(36) NOT NULL PRIMARY KEY, USER_ID VARCHAR(36) NOT NULL, NAME VARCHAR(255) NOT NULL, VALUE VARCHAR(255))");
            st.execute("INSERT INTO USER_ENTITY (ID, USERNAME, REALM_ID, FEDERATION_LINK) VALUES "
                    + "('user-1', 'anna.emp', 'UniGraz', 'fed-pers'), "
                    + "('user-2', 'anna.stud', 'UniGraz', 'fed-stud'), "
                    + "('user-3', 'max.stud', 'UniGraz', 'fed-stud'), "
                    + "('user-mail', 'office.mail', 'UniGraz', 'fed-mail'), "
                    + "('user-local', 'local.admin', 'UniGraz', NULL), "
                    + "('user-other', 'other.user', 'OtherRealm', 'fed-pers')");

            Database database = DatabaseFactory.getInstance()
                    .findCorrectDatabaseImplementation(new JdbcConnection(conn));
            try (Liquibase liquibase = new Liquibase(
                    "META-INF/db/changelog/geoaware-changelog.xml",
                    new ClassLoaderResourceAccessor(),
                    database)) {
                liquibase.update("");
                // Running a second time must be a clean no-op
                liquibase.update("");
            }
        }

        Configuration cfg = new Configuration();
        cfg.setProperty("hibernate.connection.driver_class", "org.h2.Driver");
        cfg.setProperty("hibernate.connection.url", JDBC_URL);
        cfg.setProperty("hibernate.connection.username", DB_USER);
        cfg.setProperty("hibernate.connection.password", DB_PASS);
        cfg.setProperty("hibernate.hbm2ddl.auto", "none");
        cfg.addAnnotatedClass(TestUserEntity.class);
        cfg.addAnnotatedClass(TestUserAttributeEntity.class);
        cfg.addAnnotatedClass(UserAgentEntity.class);
        cfg.addAnnotatedClass(AsnEntity.class);
        cfg.addAnnotatedClass(LoginRecordEntity.class);

        emf = cfg.buildSessionFactory();
        em = emf.createEntityManager();
        repository = new JpaLoginRecordRepository(em);
    }

    @AfterEach
    void tearDown() {
        if (em != null && em.isOpen()) {
            em.close();
        }
        if (emf != null && emf.isOpen()) {
            emf.close();
        }
    }

    @Test
    void deduplicatesUserAgentsAndAsnsAcrossLogins() {
        String ua1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0";
        String ua2 = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) StudoBrowser/5.0";
        DeviceRepresentation dev1 = device("Windows", "10", "Chrome/130.0.0", "Other", false);
        DeviceRepresentation dev2 = device("iOS", "18.0", "StudoBrowser", "iPhone", true);

        // Includes a 32-bit unsigned ASN > Integer.MAX_VALUE
        GeoIpInfo geoAt = new GeoIpInfo("143.50.1.10", "AT", "Austria", 1205L, "uni-graz.at", "University of Graz");
        GeoIpInfo geoHighAsn = new GeoIpInfo("198.51.100.7", "DE", "Germany", 4200000001L, "example.de", "Example Net");

        Instant t1 = Instant.now().minus(2, ChronoUnit.HOURS);
        Instant t2 = Instant.now().minus(1, ChronoUnit.HOURS);
        Instant t3 = Instant.now();

        inTx(() -> {
            repository.recordLogin("user-1", t1, geoAt, dev1, ua1, false);
            repository.recordLogin("user-1", t2, geoAt, dev1, ua1, false);
            repository.recordLogin("user-2", t3, geoHighAsn, dev2, ua2, true);
        });

        em.clear();

        Long loginCount = em.createQuery("SELECT COUNT(r) FROM LoginRecordEntity r", Long.class).getSingleResult();
        Long uaCount = em.createQuery("SELECT COUNT(ua) FROM UserAgentEntity ua", Long.class).getSingleResult();
        Long asnCount = em.createQuery("SELECT COUNT(a) FROM AsnEntity a", Long.class).getSingleResult();

        assertEquals(3L, loginCount);
        assertEquals(2L, uaCount, "Identical User-Agent must be deduplicated into 1 row");
        assertEquals(2L, asnCount, "Identical ASN must be deduplicated into 1 row");

        AsnEntity highAsn = em.find(AsnEntity.class, 4200000001L);
        assertNotNull(highAsn);
        assertEquals("example.de", highAsn.getAsDomain());
        assertEquals("Example Net", highAsn.getAsName());
    }

    @Test
    void truncatesOverlongUserAgentAndChecksKnownCountry() {
        String longUa = "A".repeat(700);
        GeoIpInfo geo = new GeoIpInfo("8.8.8.8", "us", "United States", 15169L, "google.com", "Google LLC");

        inTx(() -> repository.recordLogin("user-1", Instant.now(), geo, null, longUa, false));
        em.clear();

        assertTrue(repository.hasCountryBeenUsed("user-1", "US"));
        assertTrue(repository.hasCountryBeenUsed("user-1", "us"));
        assertFalse(repository.hasCountryBeenUsed("user-1", "AT"));
        assertFalse(repository.hasCountryBeenUsed("user-1", null));

        List<LoginRecordEntity> records = repository.findFiltered(
                LoginRecordFilter.builder().userId("user-1").build(), 0, 10);
        assertEquals(1, records.size());
        assertEquals(UserAgentEntity.USER_AGENT_MAX_LENGTH, records.getFirst().getUserAgent().getUserAgent().length());
        assertEquals("US", records.getFirst().getCountryCode());
    }

    @Test
    void supportsFilteringPaginationAndRealmIsolation() {
        Instant base = Instant.parse("2026-12-10T12:00:00Z");
        DeviceRepresentation chrome = device("Windows", "10", "Chrome/130", "Other", false);
        DeviceRepresentation firefox = device("Linux", null, "Firefox/132", "Other", false);

        inTx(() -> {
            repository.recordLogin("user-1", base, new GeoIpInfo("143.50.1.1", "AT", "Austria", 1205L, "uni-graz.at", "University of Graz"), chrome, "UA-Chrome-1", false);
            repository.recordLogin("user-1", base.plus(1, ChronoUnit.DAYS), new GeoIpInfo("143.50.2.5", "AT", "Austria", 1205L, "uni-graz.at", "University of Graz"), firefox, "UA-Firefox-StudoBrowser", false);
            repository.recordLogin("user-1", base.plus(2, ChronoUnit.DAYS), new GeoIpInfo("91.114.5.9", "DE", "Germany", 3320L, "telekom.de", "Deutsche Telekom AG"), chrome, "UA-Chrome-1", true);
            repository.recordLogin("user-other", base.plus(3, ChronoUnit.DAYS), new GeoIpInfo("1.1.1.1", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"), chrome, "UA-Chrome-1", true);
        });
        em.clear();

        // Pagination & descending time order
        List<LoginRecordEntity> page1 = repository.findFiltered(LoginRecordFilter.builder().userId("user-1").build(), 0, 2);
        List<LoginRecordEntity> page2 = repository.findFiltered(LoginRecordFilter.builder().userId("user-1").build(), 2, 2);
        assertEquals(2, page1.size());
        assertEquals(1, page2.size());
        assertEquals("91.114.5.9", page1.get(0).getIpAddress());
        assertEquals("143.50.2.5", page1.get(1).getIpAddress());
        assertEquals("143.50.1.1", page2.get(0).getIpAddress());

        // IP prefix filter (and wildcard escaping prevents '%' from matching all rows)
        LoginRecordFilter ipFilter = LoginRecordFilter.builder().userId("user-1").ipAddress("143.50.").build();
        assertEquals(2L, repository.countFiltered(ipFilter));
        assertEquals(0L, repository.countFiltered(LoginRecordFilter.builder().userId("user-1").ipAddress("%").build()));
        assertEquals(0L, repository.countFiltered(LoginRecordFilter.builder().userId("user-1").search("%").build()));

        // Keyset pagination produces the exact same descending order without OFFSET
        List<LoginRecordEntity> keyset1 = repository.findFilteredBatchAfter(
                LoginRecordFilter.builder().userId("user-1").build(), null, null, 2);
        assertEquals(2, keyset1.size());
        LoginRecordEntity last1 = keyset1.getLast();
        List<LoginRecordEntity> keyset2 = repository.findFilteredBatchAfter(
                LoginRecordFilter.builder().userId("user-1").build(), last1.getTime(), last1.getId(), 2);
        assertEquals(1, keyset2.size());
        assertEquals("143.50.1.1", keyset2.getFirst().getIpAddress());

        // Country & ASN filter
        LoginRecordFilter deFilter = LoginRecordFilter.builder().userId("user-1").countryCode("de").asn(3320L).build();
        assertEquals(1L, repository.countFiltered(deFilter));

        // Date range filter
        LoginRecordFilter dateFilter = LoginRecordFilter.builder()
                .userId("user-1")
                .dateFrom(base.plus(12, ChronoUnit.HOURS))
                .dateTo(base.plus(36, ChronoUnit.HOURS))
                .build();
        assertEquals(1L, repository.countFiltered(dateFilter));

        // Free-text search (User-Agent & AS name)
        assertEquals(1L, repository.countFiltered(LoginRecordFilter.builder().userId("user-1").search("studobrowser").build()));
        assertEquals(1L, repository.countFiltered(LoginRecordFilter.builder().userId("user-1").search("telekom").build()));

        // Email sent filter
        assertEquals(1L, repository.countFiltered(LoginRecordFilter.builder().userId("user-1").emailSent(true).build()));
        assertEquals(2L, repository.countFiltered(LoginRecordFilter.builder().userId("user-1").emailSent(false).build()));

        // Realm isolation on realm-wide query
        LoginRecordFilter realmFilter = LoginRecordFilter.builder().realmId("UniGraz").build();
        assertEquals(3L, repository.countFiltered(realmFilter));
    }

    @Test
    void filtersByFederationIdIncludingLocalAndSelectiveIndexPath() {
        Instant base = Instant.parse("2026-12-16T12:00:00Z");
        inTx(() -> {
            repository.recordLogin("user-1", base,
                    new GeoIpInfo("143.50.1.1", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    null, "UA1", false, RiskFlags.NONE);
            repository.recordLogin("user-1", base.plus(5, ChronoUnit.MINUTES),
                    new GeoIpInfo("73.15.20.1", "US", "United States", 7922L, "comcast.net", "Comcast"),
                    null, "UA2", true, RiskFlags.IMPOSSIBLE_TRAVEL);
            repository.recordLogin("user-2", base.plus(10, ChronoUnit.MINUTES),
                    new GeoIpInfo("80.109.10.5", "AT", "Austria", 8447L, "a1.net", "A1"),
                    null, "UA1", false, RiskFlags.NONE);
            repository.recordLogin("user-local", base.plus(15, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.10.10", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    null, "UA1", false, RiskFlags.NONE);
            // Same federation ID in another realm must be isolated
            repository.recordLogin("user-other", base.plus(20, ChronoUnit.MINUTES),
                    new GeoIpInfo("1.1.1.1", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"),
                    null, "UA1", false, RiskFlags.IMPOSSIBLE_TRAVEL);
        });
        em.clear();

        // Unfiltered federation query (uses small-federation probe IN (:userIds))
        LoginRecordFilter persFilter = LoginRecordFilter.builder().realmId("UniGraz").federationId("fed-pers").build();
        assertEquals(2L, repository.countFiltered(persFilter));
        assertEquals(2, repository.findFiltered(persFilter, 0, 10).size());

        LoginRecordFilter studFilter = LoginRecordFilter.builder().realmId("UniGraz").federationId("fed-stud").build();
        assertEquals(1L, repository.countFiltered(studFilter));
        assertEquals("user-2", repository.findFiltered(studFilter, 0, 10).getFirst().getUserId());

        // Local (non-federated) users
        LoginRecordFilter localFilter = LoginRecordFilter.builder()
                .realmId("UniGraz").federationId(LoginRecordFilter.LOCAL_FEDERATION).build();
        assertEquals(1L, repository.countFiltered(localFilter));
        assertEquals("user-local", repository.findFiltered(localFilter, 0, 10).getFirst().getUserId());

        // Non-existent federation short-circuits cleanly to empty
        LoginRecordFilter missingFed = LoginRecordFilter.builder().realmId("UniGraz").federationId("fed-none").build();
        assertEquals(0L, repository.countFiltered(missingFed));
        assertTrue(repository.findFiltered(missingFed, 0, 10).isEmpty());

        // Combined with selective riskFlag filter (uses no-join batch verification path)
        LoginRecordFilter persRisk = LoginRecordFilter.builder()
                .realmId("UniGraz").federationId("fed-pers").riskFlagMask(RiskFlags.IMPOSSIBLE_TRAVEL).build();
        assertEquals(1L, repository.countFiltered(persRisk));
        assertEquals("73.15.20.1", repository.findFiltered(persRisk, 0, 10).getFirst().getIpAddress());
    }

    @Test
    void largeRealmBatchVerificationHandlesInterleavedRealmsPaginationKeysetAndFederations() {
        // smallUserScopeLimit=0 forces the large-realm no-join batch verification path
        JpaLoginRecordRepository largeRealmRepo = new JpaLoginRecordRepository(em, 0);
        Instant base = Instant.parse("2026-12-17T03:00:00Z");

        inTx(() -> {
            // Interleave UniGraz and OtherRealm rows, including identical timestamps to exercise (time, id) tie-breaking
            repository.recordLogin("user-1", base,
                    new GeoIpInfo("143.50.1.1", "AT", "Austria", 1205L, "uni-graz.at", "UniGraz"),
                    null, "UA-1", false, RiskFlags.NONE);
            repository.recordLogin("user-other", base.plus(1, ChronoUnit.MINUTES),
                    new GeoIpInfo("1.1.1.1", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"),
                    null, "UA-Other", false, RiskFlags.NONE);
            repository.recordLogin("user-2", base.plus(2, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.1.2", "AT", "Austria", 1205L, "uni-graz.at", "UniGraz"),
                    null, "UA-2", false, RiskFlags.NONE);
            repository.recordLogin("user-other", base.plus(2, ChronoUnit.MINUTES),
                    new GeoIpInfo("1.1.1.2", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"),
                    null, "UA-Other", false, RiskFlags.NONE);
            repository.recordLogin("user-local", base.plus(2, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.1.3", "AT", "Austria", 1205L, "uni-graz.at", "UniGraz"),
                    null, "UA-Local", true, RiskFlags.VPN);
            repository.recordLogin("user-other", base.plus(3, ChronoUnit.MINUTES),
                    new GeoIpInfo("1.1.1.3", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"),
                    null, "UA-Other", false, RiskFlags.NONE);
            repository.recordLogin("user-1", base.plus(4, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.1.4", "DE", "Germany", 3320L, "telekom.de", "Telekom"),
                    null, "UA-Telekom", true, RiskFlags.IMPOSSIBLE_TRAVEL);
            repository.recordLogin("user-other", base.plus(5, ChronoUnit.MINUTES),
                    new GeoIpInfo("1.1.1.4", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"),
                    null, "UA-Other", false, RiskFlags.NONE);
        });
        em.clear();

        LoginRecordFilter realmFilter = LoginRecordFilter.builder().realmId("UniGraz").build();

        // Offset pagination across multiple adaptive batches with interleaved OtherRealm rows
        List<LoginRecordEntity> p1 = largeRealmRepo.findFiltered(realmFilter, 0, 2);
        List<LoginRecordEntity> p2 = largeRealmRepo.findFiltered(realmFilter, 2, 2);
        List<LoginRecordEntity> p3 = largeRealmRepo.findFiltered(realmFilter, 4, 2);
        assertEquals(List.of("143.50.1.4", "143.50.1.3"), p1.stream().map(LoginRecordEntity::getIpAddress).toList());
        assertEquals(List.of("143.50.1.2", "143.50.1.1"), p2.stream().map(LoginRecordEntity::getIpAddress).toList());
        assertTrue(p3.isEmpty());

        // Keyset pagination produces identical order across tie timestamps
        List<LoginRecordEntity> k1 = largeRealmRepo.findFilteredBatchAfter(realmFilter, null, null, 2);
        assertEquals(List.of("143.50.1.4", "143.50.1.3"), k1.stream().map(LoginRecordEntity::getIpAddress).toList());
        LoginRecordEntity cursor = k1.getLast();
        List<LoginRecordEntity> k2 = largeRealmRepo.findFilteredBatchAfter(realmFilter, cursor.getTime(), cursor.getId(), 2);
        assertEquals(List.of("143.50.1.2", "143.50.1.1"), k2.stream().map(LoginRecordEntity::getIpAddress).toList());
        LoginRecordEntity cursor2 = k2.getLast();
        assertTrue(largeRealmRepo.findFilteredBatchAfter(realmFilter, cursor2.getTime(), cursor2.getId(), 2).isEmpty());

        // Federation filtering on the large-realm no-join path
        LoginRecordFilter fedPers = LoginRecordFilter.builder().realmId("UniGraz").federationId("fed-pers").build();
        assertEquals(List.of("143.50.1.4", "143.50.1.1"),
                largeRealmRepo.findFiltered(fedPers, 0, 10).stream().map(LoginRecordEntity::getIpAddress).toList());

        LoginRecordFilter fedLocal = LoginRecordFilter.builder()
                .realmId("UniGraz").federationId(LoginRecordFilter.LOCAL_FEDERATION).build();
        assertEquals(List.of("143.50.1.3"),
                largeRealmRepo.findFiltered(fedLocal, 0, 10).stream().map(LoginRecordEntity::getIpAddress).toList());

        // Empty realm on small-realm probe path short-circuits cleanly
        LoginRecordFilter emptyRealm = LoginRecordFilter.builder().realmId("NonExistentRealm").build();
        assertTrue(repository.findFiltered(emptyRealm, 0, 10).isEmpty());
        assertEquals(0L, repository.countFiltered(emptyRealm));
    }

    @Test
    void cleanupDeletesExpiredLoginsAndPrunesOrphanLookups() {
        Instant oldTime = Instant.now().minus(40, ChronoUnit.DAYS);
        Instant recentTime = Instant.now().minus(1, ChronoUnit.HOURS);

        inTx(() -> {
            repository.recordLogin("user-1", oldTime,
                    new GeoIpInfo("198.51.100.1", "US", "United States", 64500L, "old.example", "Old ISP"),
                    device("macOS", "13", "Safari", "Mac", false),
                    "Old-Unique-UA", false);
            repository.recordLogin("user-1", recentTime,
                    new GeoIpInfo("143.50.1.2", "AT", "Austria", 1205L, "uni-graz.at", "University of Graz"),
                    device("Windows", "11", "Chrome", "Other", false),
                    "Recent-Unique-UA", false);
        });
        em.clear();

        long deleted = inTxReturn(() -> repository.cleanupOldRecords(24 * 30, false));
        em.clear();

        assertEquals(1L, deleted);
        assertEquals(1L, em.createQuery("SELECT COUNT(r) FROM LoginRecordEntity r", Long.class).getSingleResult());
        // Orphans preserved until pruneOrphans=true runs
        assertEquals(2L, em.createQuery("SELECT COUNT(ua) FROM UserAgentEntity ua", Long.class).getSingleResult());
        assertEquals(2L, em.createQuery("SELECT COUNT(a) FROM AsnEntity a", Long.class).getSingleResult());

        long deletedSecond = inTxReturn(() -> repository.cleanupOldRecords(24 * 30, true));
        em.clear();

        assertEquals(0L, deletedSecond);
        assertEquals(1L, em.createQuery("SELECT COUNT(ua) FROM UserAgentEntity ua", Long.class).getSingleResult());
        assertEquals(1L, em.createQuery("SELECT COUNT(a) FROM AsnEntity a", Long.class).getSingleResult());
        assertNull(em.find(AsnEntity.class, 64500L));
        assertNotNull(em.find(AsnEntity.class, 1205L));
    }

    @Test
    void stripsControlCharactersFromUserAgent() {
        String dirty = "Mozilla/5.0\r\nFAKE_LOG_LINE\u0000\u001B[31m\tChrome/130";
        String clean = UserAgentEntity.normalizeUserAgent(dirty);
        assertEquals("Mozilla/5.0  FAKE_LOG_LINE[31m Chrome/130", clean);
    }

    @Test
    void deletingUserCascadesToLogins() throws Exception {
        inTx(() -> repository.recordLogin("user-2", Instant.now(),
                new GeoIpInfo("143.50.1.3", "AT", "Austria", 1205L, "uni-graz.at", "University of Graz"),
                null, "Cascade-UA", false));
        em.clear();

        try (Connection conn = DriverManager.getConnection(JDBC_URL, DB_USER, DB_PASS);
             Statement st = conn.createStatement()) {
            st.execute("DELETE FROM USER_ENTITY WHERE ID = 'user-2'");
        }

        assertEquals(0L, repository.countFiltered(LoginRecordFilter.builder().userId("user-2").build()));
    }

    @Test
    void legacyNullUaHashMatchesOneShotMigrationFormula() {
        byte[] fromEntity = UserAgentEntity.computeHash(null, "Windows", "10", "Chrome/130", "Other", false);
        byte[] expected = UserAgentEntity.sha256("v1\u0000Windows\u000010\u0000Chrome/130\u0000Other\u00000");
        assertArrayEquals(expected, fromEntity);
    }

    @Test
    void filtersByRiskFlagsExcludeCountryAndSummarizesUser() {
        Instant base = Instant.parse("2026-12-16T10:00:00Z");
        inTx(() -> {
            repository.recordLogin("user-1", base,
                    new GeoIpInfo("143.50.1.1", "AT", "Austria", 1205L, "uni-graz.at", "UniGraz"),
                    null, "UA1", false, RiskFlags.NONE);
            repository.recordLogin("user-1", base.plus(10, ChronoUnit.MINUTES),
                    new GeoIpInfo("185.65.134.10", "NL", "Netherlands", 9009L, "m247.com", "M247"),
                    null, "UA1", true, RiskFlags.VPN | RiskFlags.HOSTING);
            repository.recordLogin("user-1", base.plus(20, ChronoUnit.MINUTES),
                    new GeoIpInfo("73.15.20.1", "US", "United States", 7922L, "comcast.net", "Comcast"),
                    null, "UA2", true, RiskFlags.IMPOSSIBLE_TRAVEL);
            repository.recordLogin("user-1", base.plus(30, ChronoUnit.MINUTES),
                    new GeoIpInfo("104.28.10.2", "AT", "Austria", 714L, "apple.com", "Apple"),
                    null, "UA2", false, RiskFlags.RELAY);
            repository.recordLogin("user-1", base.plus(35, ChronoUnit.MINUTES),
                    new GeoIpInfo("10.20.30.40", null, null, null, null, null),
                    null, "UA2", false, RiskFlags.NONE);
        });
        em.clear();

        assertEquals(1L, repository.countFiltered(LoginRecordFilter.builder()
                .userId("user-1").riskFlagMask(RiskFlags.IMPOSSIBLE_TRAVEL).build()));
        assertEquals(1L, repository.countFiltered(LoginRecordFilter.builder()
                .userId("user-1").riskFlagMask(RiskFlags.VPN).build()));
        assertEquals(3L, repository.countFiltered(LoginRecordFilter.builder()
                .userId("user-1").riskFlagMask(RiskFlags.ALL_KNOWN_MASK).build()));
        assertEquals(2L, repository.countFiltered(LoginRecordFilter.builder()
                .userId("user-1").excludeCountryCode("AT").build()),
                "Non-AT filter must exclude private/null-country IPs such as 10.0.0.0/8");

        List<LoginRecordEntity> recent = repository.findRecentLogins("user-1", base.plus(15, ChronoUnit.MINUTES), 5);
        assertEquals(3, recent.size());
        assertEquals("10.20.30.40", recent.get(0).getIpAddress());
        assertEquals("104.28.10.2", recent.get(1).getIpAddress());
        assertEquals("73.15.20.1", recent.get(2).getIpAddress());

        UserLoginSummary summary = repository.summarizeUser("user-1");
        assertEquals(5L, summary.totalLogins());
        assertEquals(2L, summary.emailSentCount());
        assertEquals(1L, summary.impossibleTravelCount());
        assertEquals(1L, summary.vpnCount());
        assertEquals(1L, summary.hostingCount());
        assertEquals(1L, summary.relayCount());
        assertEquals("AT", summary.countries().getFirst());
        assertEquals(3, summary.countries().size());

        // Historical clean country & ASN familiarity lookups
        assertTrue(repository.hasCleanCountryHistoryBefore("user-1", "AT", base.plus(5, ChronoUnit.MINUTES)));
        assertFalse(repository.hasCleanCountryHistoryBefore("user-1", "AT", base));
        // US and NL rows have non-zero RISK_FLAGS (IMPOSSIBLE_TRAVEL / VPN) so they do not count as clean familiarity
        assertFalse(repository.hasCleanCountryHistoryBefore("user-1", "US", base.plus(2, ChronoUnit.DAYS)));
        assertFalse(repository.hasCleanCountryHistoryBefore("user-1", "NL", base.plus(2, ChronoUnit.DAYS)));

        assertTrue(repository.hasCleanAsnHistoryBefore("user-1", 1205L, "AT", base.plus(5, ChronoUnit.MINUTES)));
        assertFalse(repository.hasCleanAsnHistoryBefore("user-1", 1205L, "AT", base));
        assertFalse(repository.hasCleanAsnHistoryBefore("user-1", 1205L, "US", base.plus(2, ChronoUnit.DAYS)));
        assertFalse(repository.hasCleanAsnHistoryBefore("user-1", 7922L, "US", base.plus(2, ChronoUnit.DAYS)));
        assertFalse(repository.hasCleanAsnHistoryBefore("user-1", null, "AT", base.plus(2, ChronoUnit.DAYS)));
    }

    @Test
    void storesDeviceIdFiltersByDeviceDetectsSharedDevicesAndChecksCleanDeviceHistory() {
        Instant base = Instant.parse("2026-12-16T10:00:00Z");
        byte[] personalDev = org.b2code.loginhistory.DeviceCookieHelper.parseHex("11111111111111111111111111111111");
        byte[] sharedDev = org.b2code.loginhistory.DeviceCookieHelper.parseHex("22222222222222222222222222222222");
        byte[] flaggedOnlyDev = org.b2code.loginhistory.DeviceCookieHelper.parseHex("33333333333333333333333333333333");

        inTx(() -> {
            repository.recordLogin("user-1", base,
                    new GeoIpInfo("143.50.1.1", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    null, "Chrome/130", false, RiskFlags.NONE, personalDev);
            repository.recordLogin("user-1", base.plus(10, ChronoUnit.MINUTES),
                    new GeoIpInfo("73.15.20.1", "US", "United States", 7922L, "comcast.net", "Comcast"),
                    null, "Chrome/130", false, RiskFlags.IMPOSSIBLE_TRAVEL, flaggedOnlyDev);

            // Shared lab PC used by 3 distinct users
            repository.recordLogin("user-1", base.plus(20, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.2.1", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    null, "Chrome/130", false, RiskFlags.NONE, sharedDev);
            repository.recordLogin("user-2", base.plus(25, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.2.1", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    null, "Chrome/130", false, RiskFlags.NONE, sharedDev);
            repository.recordLogin("user-local", base.plus(30, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.2.1", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    null, "Chrome/130", false, RiskFlags.NONE, sharedDev);
        });
        em.clear();

        // Filter by deviceId across realm
        List<LoginRecordEntity> personalRows = repository.findFiltered(
                LoginRecordFilter.builder().realmId("UniGraz").deviceId(personalDev).build(), 0, 10);
        assertEquals(1, personalRows.size());
        assertArrayEquals(personalDev, personalRows.getFirst().getDeviceId());
        assertEquals(3L, repository.countFiltered(
                LoginRecordFilter.builder().realmId("UniGraz").deviceId(sharedDev).build()));

        // Distinct user counts (capped at threshold)
        assertEquals(1, repository.countDistinctUsersForDevice(personalDev, 3));
        assertEquals(3, repository.countDistinctUsersForDevice(sharedDev, 3));
        assertEquals(2, repository.countDistinctUsersForDevice(sharedDev, 2));

        // Clean device history (with and without age cutoff; flagged-only device does not qualify)
        assertTrue(repository.hasCleanDeviceHistoryBefore("user-1", personalDev, null));
        assertTrue(repository.hasCleanDeviceHistoryBefore("user-1", personalDev, base.plus(5, ChronoUnit.MINUTES)));
        assertFalse(repository.hasCleanDeviceHistoryBefore("user-1", personalDev, base));
        assertFalse(repository.hasCleanDeviceHistoryBefore("user-2", personalDev, null));
        assertFalse(repository.hasCleanDeviceHistoryBefore("user-1", flaggedOnlyDev, null));

        // Add an OtherRealm login on sharedDev and personalDev to verify strict realm isolation
        inTx(() -> {
            repository.recordLogin("user-other", base.plus(40, ChronoUnit.MINUTES),
                    new GeoIpInfo("1.1.1.1", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"),
                    device("macOS", "15", "Safari", "Mac", false), "Safari/18", false, RiskFlags.NONE, sharedDev);
            repository.recordLogin("user-other", base.plus(45, ChronoUnit.MINUTES),
                    new GeoIpInfo("1.1.1.2", "AU", "Australia", 13335L, "cloudflare.com", "Cloudflare"),
                    device("macOS", "15", "Safari", "Mac", false), "Safari/18", false, RiskFlags.NONE, personalDev);
        });
        em.clear();

        // Batched per-page distinct user counts strictly scoped to UniGraz
        java.util.Map<String, Long> counts = repository.countDistinctUsersByDeviceIds(
                "UniGraz", List.of(personalDev, sharedDev, sharedDev));
        assertEquals(1L, counts.get("11111111111111111111111111111111"));
        assertEquals(3L, counts.get("22222222222222222222222222222222"));

        // Realm-wide shared devices list must only include UniGraz users and UniGraz latest login metadata
        List<SharedDeviceSummary> shared3 = repository.findSharedDevices("UniGraz", 3, 50);
        assertEquals(1, shared3.size());
        SharedDeviceSummary top = shared3.getFirst();
        assertArrayEquals(sharedDev, top.deviceId());
        assertEquals(3L, top.distinctUserCount());
        assertEquals(3L, top.loginCount());
        assertEquals("143.50.2.1", top.lastIpAddress(), "Must ignore newer OtherRealm login on same browser");
        assertEquals("AT", top.lastCountryCode());
        assertEquals(1114L, top.lastAsn());

        // personalDev has 1 user in UniGraz + 1 in OtherRealm (= 2 total), so in UniGraz minUsers=2 must still exclude it
        List<SharedDeviceSummary> shared2 = repository.findSharedDevices("UniGraz", 2, 50);
        assertEquals(1, shared2.size());
        assertArrayEquals(sharedDev, shared2.getFirst().deviceId());
    }

    @Test
    void sharedDevicePersonDeduplicationIgnoredFederationsBackfillAndCampusScope() throws Exception {
        // user-1 (anna.emp) and user-2 (anna.stud) are the SAME person via UGOPersonId = P-1001.
        // user-3 (max.stud) is a DIFFERENT person (UGOPersonId = P-2002).
        // user-mail is in ignored federation 'fed-mail'.
        // user-local has geoawareIgnoreShared=true.
        try (Connection conn = DriverManager.getConnection(JDBC_URL, DB_USER, DB_PASS);
             Statement st = conn.createStatement()) {
            st.execute("INSERT INTO USER_ATTRIBUTE (ID, USER_ID, NAME, VALUE) VALUES "
                    + "('a1', 'user-1', 'UGOPersonId', 'P-1001'), "
                    + "('a2', 'user-2', 'UGOPersonId', 'P-1001'), "
                    + "('a3', 'user-3', 'UGOPersonId', 'P-2002'), "
                    + "('a4', 'user-local', 'geoawareIgnoreShared', 'true')");
        }

        SharedDevicePolicy policy = new SharedDevicePolicy(
                2,
                "UGOPersonId",
                java.util.Set.of("fed-mail"),
                "geoawareIgnoreShared");
        SharedDevicePolicy.ResolvedIgnoredFederations ignoredFeds =
                new SharedDevicePolicy.ResolvedIgnoredFederations(false, java.util.Set.of("fed-mail"));

        NetworkIntelProvider intel = new NetworkIntelProvider() {
            @Override
            public NetworkClassification classify(String ip, Long asn) {
                if (ip != null && (ip.startsWith("143.50.") || ip.startsWith("10.210."))) {
                    return new NetworkClassification(true, ip.startsWith("10.210."), false, false, false);
                }
                return NetworkClassification.NONE;
            }

            @Override
            public void close() {
            }
        };

        Instant base = Instant.now().minus(48, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS);
        byte[] annaDualAccountDev = DeviceCookieHelper.parseHex("aaaa1111aaaa1111aaaa1111aaaa1111");
        byte[] campusSharedDev = DeviceCookieHelper.parseHex("bbbb2222bbbb2222bbbb2222bbbb2222");
        byte[] externalSharedDev = DeviceCookieHelper.parseHex("cccc3333cccc3333cccc3333cccc3333");

        inTx(() -> {
            // Anna uses student + employee + shared mailbox + ignored local test account on her own laptop => STILL 1 person!
            repository.recordLogin("user-1", base,
                    new GeoIpInfo("143.50.10.10", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    device("macOS", "15", "Safari", "Mac", false), "Safari/18", false, RiskFlags.NONE, annaDualAccountDev);
            repository.recordLogin("user-2", base.plus(5, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.10.10", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    device("macOS", "15", "Safari", "Mac", false), "Safari/18", false, RiskFlags.NONE, annaDualAccountDev);
            repository.recordLogin("user-mail", base.plus(6, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.10.10", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    device("macOS", "15", "Safari", "Mac", false), "Safari/18", false, RiskFlags.NONE, annaDualAccountDev);
            repository.recordLogin("user-local", base.plus(7, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.10.10", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    device("macOS", "15", "Safari", "Mac", false), "Safari/18", false, RiskFlags.NONE, annaDualAccountDev);

            // Campus/UniVPN shared browser (2 distinct people: Anna with 2 accounts + Max, last IP on 10.210.x.x UniVPN)
            repository.recordLogin("user-1", base.plus(10, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.20.1", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    device("Windows", "11", "Chrome", "Other", false), "Chrome/130", false, RiskFlags.NONE, campusSharedDev);
            repository.recordLogin("user-2", base.plus(12, ChronoUnit.MINUTES),
                    new GeoIpInfo("143.50.20.1", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    device("Windows", "11", "Chrome", "Other", false), "Chrome/130", false, RiskFlags.NONE, campusSharedDev);
            repository.recordLogin("user-3", base.plus(20, ChronoUnit.MINUTES),
                    new GeoIpInfo("10.210.5.12", "AT", "Austria", 1114L, "uni-graz.at", "UniGraz"),
                    device("Windows", "11", "Chrome", "Other", false), "Chrome/130", true, RiskFlags.SHARED_DEVICE, campusSharedDev);

            // External shared browser (Anna + Max from an external IP)
            repository.recordLogin("user-1", base.plus(30, ChronoUnit.MINUTES),
                    new GeoIpInfo("80.109.10.5", "AT", "Austria", 8447L, "a1.net", "A1"),
                    device("Linux", "6", "Firefox", "Other", false), "Firefox/132", false, RiskFlags.SHARED_DEVICE | RiskFlags.VPN, externalSharedDev);
            repository.recordLogin("user-3", base.plus(35, ChronoUnit.MINUTES),
                    new GeoIpInfo("80.109.10.5", "AT", "Austria", 8447L, "a1.net", "A1"),
                    device("Linux", "6", "Firefox", "Other", false), "Firefox/132", false, RiskFlags.SHARED_DEVICE, externalSharedDev);
        });
        em.clear();

        // 1. Login-time evaluation: Anna's dual-account + mail + ignored laptop stays 1 person (NOT shared!)
        SharedDeviceEvaluation annaEval = repository.evaluateSharedDeviceForLogin(
                annaDualAccountDev, "user-2", policy, ignoredFeds, 2);
        assertEquals(1, annaEval.previousDistinctPersons());
        assertEquals(1, annaEval.currentDistinctPersons());
        assertFalse(annaEval.isShared(2));

        // If Max (user-3) now logs into Anna's laptop => crosses threshold 1 -> 2!
        SharedDeviceEvaluation crossingEval = repository.evaluateSharedDeviceForLogin(
                annaDualAccountDev, "user-3", policy, ignoredFeds, 2);
        assertEquals(1, crossingEval.previousDistinctPersons());
        assertEquals(2, crossingEval.currentDistinctPersons());
        assertTrue(crossingEval.isShared(2));
        assertTrue(crossingEval.crossedThreshold(2));

        // One-time backfill marks earlier rows on campusSharedDev with SHARED_DEVICE bit
        int updated = inTxReturn(() -> repository.markDeviceRowsShared(campusSharedDev));
        assertEquals(2, updated);
        em.clear();

        // 2. Risk flag filtering: SHARED_DEVICE matches bit 16; ANY excludes SHARED_DEVICE-only rows!
        List<LoginRecordEntity> sharedFlagRows = repository.findFiltered(
                LoginRecordFilter.builder().realmId("UniGraz").riskFlagMask(RiskFlags.SHARED_DEVICE).build(), 0, 20);
        assertEquals(5, sharedFlagRows.size());
        List<LoginRecordEntity> anyRiskRows = repository.findFiltered(
                LoginRecordFilter.builder().realmId("UniGraz").riskFlagMask(RiskFlags.ANY_RISK_MASK).build(), 0, 20);
        assertEquals(1, anyRiskRows.size(), "ANY must only match VPN|HOSTING|RELAY|IMPOSSIBLE_TRAVEL, not SHARED_DEVICE-only rows");
        assertTrue(RiskFlags.hasFlag(anyRiskRows.getFirst().getRiskFlags(), RiskFlags.VPN));

        // Clean country history still recognizes AT from SHARED_DEVICE-only campus row
        assertTrue(repository.hasCleanCountryHistoryBefore("user-3", "AT", base.plus(25, ChronoUnit.MINUTES)));
        // User summary tracks sharedDeviceCount separately
        UserLoginSummary maxSummary = repository.summarizeUser("user-3");
        assertEquals(2L, maxSummary.sharedDeviceCount());

        // 3. Per-page badge counts deduplicate by UGOPersonId & ignored federations
        java.util.Map<String, Long> badgeCounts = repository.countDistinctUsersByDeviceIds(
                "UniGraz", List.of(annaDualAccountDev, campusSharedDev, externalSharedDev), policy, ignoredFeds);
        assertEquals(1L, badgeCounts.get("aaaa1111aaaa1111aaaa1111aaaa1111"));
        assertEquals(2L, badgeCounts.get("bbbb2222bbbb2222bbbb2222bbbb2222"));
        assertEquals(2L, badgeCounts.get("cccc3333cccc3333cccc3333cccc3333"));

        // 4. Paginated Shared Devices tab: excludes annaDualAccountDev, includes previewUsers & campus/external scope
        SharedDevicePage allPage = repository.findSharedDevicesPage(
                new SharedDeviceQuery("UniGraz", 2, SharedDeviceQuery.Scope.ALL, SharedDeviceQuery.Sort.LAST_SEEN,
                        null, null, policy, ignoredFeds, 0, 1),
                intel);
        assertEquals(1, allPage.items().size());
        assertEquals(2L, allPage.total());
        assertTrue(allPage.hasMore());
        assertArrayEquals(externalSharedDev, allPage.items().getFirst().deviceId());
        assertFalse(allPage.items().getFirst().onCampus());
        assertEquals(2, allPage.items().getFirst().previewUsers().size());

        // Campus scope includes UniVPN (10.210.5.12 => onCampus=true, trustedVpn=true)
        SharedDevicePage campusPage = repository.findSharedDevicesPage(
                new SharedDeviceQuery("UniGraz", 2, SharedDeviceQuery.Scope.CAMPUS, SharedDeviceQuery.Sort.USERS,
                        null, null, policy, ignoredFeds, 0, 20),
                intel);
        assertEquals(1, campusPage.items().size());
        SharedDeviceSummary campusSummary = campusPage.items().getFirst();
        assertArrayEquals(campusSharedDev, campusSummary.deviceId());
        assertEquals(2L, campusSummary.distinctUserCount());
        assertEquals(3L, campusSummary.distinctAccountCount());
        assertTrue(campusSummary.onCampus());
        assertTrue(campusSummary.trustedVpn());
        assertEquals(2, campusSummary.previewUsers().size());

        // External scope returns only externalSharedDev
        SharedDevicePage externalPage = repository.findSharedDevicesPage(
                new SharedDeviceQuery("UniGraz", 2, SharedDeviceQuery.Scope.EXTERNAL, SharedDeviceQuery.Sort.USERS,
                        null, null, policy, ignoredFeds, 0, 20),
                intel);
        assertEquals(1, externalPage.items().size());
        assertArrayEquals(externalSharedDev, externalPage.items().getFirst().deviceId());

        // 5. Detailed per-device user list includes personId, loginCount, emailSentCount, and ignored flag
        List<SharedDeviceUserDetail> campusUsers = repository.findUsersForSharedDevice(
                "UniGraz", campusSharedDev, policy, ignoredFeds);
        assertEquals(3, campusUsers.size());
        assertEquals("user-3", campusUsers.getFirst().userId());
        assertEquals("P-2002", campusUsers.getFirst().personId());
        assertEquals(1L, campusUsers.getFirst().emailSentCount());
        assertFalse(campusUsers.getFirst().ignored());

        List<SharedDeviceUserDetail> annaUsers = repository.findUsersForSharedDevice(
                "UniGraz", annaDualAccountDev, policy, ignoredFeds);
        assertEquals(4, annaUsers.size());
        long ignoredCount = annaUsers.stream().filter(SharedDeviceUserDetail::ignored).count();
        assertEquals(2L, ignoredCount, "user-mail (ignored federation) and user-local (ignored attribute) must be marked ignored");
    }

    @Test
    void hasCountryBeenUsedSinceRespectsCutoffTimestamp() {
        Instant now = Instant.parse("2026-12-17T12:00:00Z");
        GeoIpInfo seGeo = new GeoIpInfo("89.47.191.6", "SE", "Sweden", 1653L, "sunet.se", "SUNET");

        inTx(() -> repository.recordLogin("user-1", now.minus(45, ChronoUnit.DAYS), seGeo, null, "Mozilla/5.0", false));

        assertTrue(repository.hasCountryBeenUsed("user-1", "SE"));
        assertTrue(repository.hasCountryBeenUsedSince("user-1", "SE", now.minus(90, ChronoUnit.DAYS)));
        assertFalse(repository.hasCountryBeenUsedSince("user-1", "SE", now.minus(30, ChronoUnit.DAYS)));
    }

    private static DeviceRepresentation device(String os, String osVersion, String browser, String deviceType, boolean mobile) {
        DeviceRepresentation d = new DeviceRepresentation();
        d.setOs(os);
        d.setOsVersion(osVersion);
        d.setBrowser(browser);
        d.setDevice(deviceType);
        d.setMobile(mobile);
        return d;
    }

    @Test
    void preMfaAttemptsEnforceCooldownDoNotPoisonKnownCountriesAndCanBeReplaced() {
        Instant base = Instant.parse("2026-12-17T12:00:00Z");
        byte[] devA = org.b2code.loginhistory.DeviceCookieHelper.parseHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        byte[] devB = org.b2code.loginhistory.DeviceCookieHelper.parseHex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

        LoginRecordEntity preMfa = inTxReturn(() -> repository.recordLogin(
                "user-1",
                base,
                new GeoIpInfo("185.10.20.30", "RU", "Russia", 12345L, "isp.ru", "ISP RU"),
                null,
                "Chrome/130",
                true,
                RiskFlags.PRE_MFA_ATTEMPT | RiskFlags.HOSTING,
                devA));
        em.clear();

        // Pre-MFA attempt must NOT count as a known country or clean familiarity or shared device
        assertFalse(repository.hasCountryBeenUsed("user-1", "RU"));
        assertFalse(repository.hasCountryBeenUsedSince("user-1", "RU", base.minus(1, ChronoUnit.DAYS)));
        assertFalse(repository.hasCleanCountryHistoryBefore("user-1", "RU", base.plus(2, ChronoUnit.DAYS)));
        assertEquals(0, repository.countDistinctUsersForDevice(devA, 2));

        // Summary counts the pre-MFA attempt and alert email, but excludes RU from known countries
        UserLoginSummary summary = repository.summarizeUser("user-1");
        assertEquals(1L, summary.totalLogins());
        assertEquals(1L, summary.emailSentCount());
        assertEquals(1L, summary.preMfaAttemptCount());
        assertTrue(summary.countries().isEmpty());

        // Cooldown checks match same IP, or same deviceId + same country within window
        Instant withinCooldown = base.minus(30, ChronoUnit.MINUTES);
        assertTrue(repository.hasRecentAlertEmail("user-1", "185.10.20.30", null, "RU", withinCooldown));
        assertTrue(repository.hasRecentAlertEmail("user-1", "185.10.20.99", devA, "RU", withinCooldown));
        assertFalse(repository.hasRecentAlertEmail("user-1", "185.10.20.99", devA, "US", withinCooldown));
        assertFalse(repository.hasRecentAlertEmail("user-1", "185.10.20.99", devB, "RU", withinCooldown));
        assertFalse(repository.hasRecentAlertEmail("user-1", "185.10.20.30", devA, "RU", base.plus(1, ChronoUnit.MINUTES)));

        // Deleting pre-MFA stub by user + timestamp + IP removes only matching PRE_MFA_ATTEMPT rows
        LoginRecordEntity completedSameTime = inTxReturn(() -> repository.recordLogin(
                "user-1",
                base,
                new GeoIpInfo("185.10.20.30", "AT", "Austria", 1114L, "uni-graz.at", "Universitaet Graz"),
                null,
                "Chrome/130",
                false,
                RiskFlags.NONE,
                devA));
        em.clear();

        assertEquals(0, inTxReturn(() -> repository.deletePreMfaAttempt("user-2", base, "185.10.20.30")));
        assertEquals(0, inTxReturn(() -> repository.deletePreMfaAttempt("user-1", base, "185.10.20.99")));
        assertEquals(1, inTxReturn(() -> repository.deletePreMfaAttempt("user-1", base, "185.10.20.30")));
        em.clear();

        // Completed login at the exact same timestamp/IP is untouched; pre-MFA row is gone
        assertEquals(1L, repository.countFiltered(LoginRecordFilter.builder().userId("user-1").build()));
        assertEquals(0L, repository.countFiltered(LoginRecordFilter.builder()
                .userId("user-1")
                .riskFlagMask(RiskFlags.PRE_MFA_ATTEMPT)
                .build()));
        assertNotNull(completedSameTime.getId());
    }

    private void inTx(Runnable work) {
        em.getTransaction().begin();
        try {
            work.run();
            em.getTransaction().commit();
        } catch (RuntimeException e) {
            if (em.getTransaction().isActive()) {
                em.getTransaction().rollback();
            }
            throw e;
        }
    }

    private <T> T inTxReturn(java.util.function.Supplier<T> work) {
        em.getTransaction().begin();
        try {
            T result = work.get();
            em.getTransaction().commit();
            return result;
        } catch (RuntimeException e) {
            if (em.getTransaction().isActive()) {
                em.getTransaction().rollback();
            }
            throw e;
        }
    }
}
