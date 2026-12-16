package org.b2code.persistence.repository;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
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

    private static final String JDBC_URL = "jdbc:h2:mem:geoaware_test;MODE=MariaDB;DATABASE_TO_UPPER=TRUE;DB_CLOSE_DELAY=-1";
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

        @Column(name = "REALM_ID", length = 255)
        public String realmId;
    }

    @BeforeEach
    void setUp() throws Exception {
        try (Connection conn = DriverManager.getConnection(JDBC_URL, DB_USER, DB_PASS);
             Statement st = conn.createStatement()) {
            st.execute("DROP ALL OBJECTS");
            st.execute("CREATE TABLE USER_ENTITY (ID VARCHAR(36) NOT NULL PRIMARY KEY, REALM_ID VARCHAR(255))");
            st.execute("INSERT INTO USER_ENTITY (ID, REALM_ID) VALUES ('user-1', 'UniGraz'), ('user-2', 'UniGraz'), ('user-other', 'OtherRealm')");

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

        // IP prefix filter
        LoginRecordFilter ipFilter = LoginRecordFilter.builder().userId("user-1").ipAddress("143.50.").build();
        assertEquals(2L, repository.countFiltered(ipFilter));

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

        long deleted = inTxReturn(() -> repository.cleanupOldRecords(24 * 30));
        em.clear();

        assertEquals(1L, deleted);
        assertEquals(1L, em.createQuery("SELECT COUNT(r) FROM LoginRecordEntity r", Long.class).getSingleResult());
        assertEquals(1L, em.createQuery("SELECT COUNT(ua) FROM UserAgentEntity ua", Long.class).getSingleResult());
        assertEquals(1L, em.createQuery("SELECT COUNT(a) FROM AsnEntity a", Long.class).getSingleResult());
        assertNull(em.find(AsnEntity.class, 64500L));
        assertNotNull(em.find(AsnEntity.class, 1205L));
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

    private static DeviceRepresentation device(String os, String osVersion, String browser, String deviceType, boolean mobile) {
        DeviceRepresentation d = new DeviceRepresentation();
        d.setOs(os);
        d.setOsVersion(osVersion);
        d.setBrowser(browser);
        d.setDevice(deviceType);
        d.setMobile(mobile);
        return d;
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
