package org.b2code.geoip.ipinfo;

import com.maxmind.db.Reader;
import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.AsnEntity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.keycloak.Config;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class IpInfoFileProviderTest {

    @Mock
    private Reader reader;

    @Test
    void skipsPrivateAndLoopbackAddressesInProductionMode() throws Exception {
        IpInfoFileProvider provider = new IpInfoFileProvider(() -> reader, null, false);

        GeoIpInfo loopback = provider.getIpInfo("127.0.0.1");
        GeoIpInfo rfc1918 = provider.getIpInfo("10.1.2.3");
        GeoIpInfo cgnat = provider.getIpInfo("100.64.5.6");
        GeoIpInfo ipv6Ula = provider.getIpInfo("fd12:3456::1");
        GeoIpInfo ipv4MappedPrivate = provider.getIpInfo("::ffff:10.0.0.1");
        GeoIpInfo hostname = provider.getIpInfo("cafe.de");

        assertEquals("127.0.0.1", loopback.ip());
        assertNull(loopback.countryCode());
        assertEquals("10.1.2.3", rfc1918.ip());
        assertNull(rfc1918.countryCode());
        assertNull(cgnat.countryCode());
        assertNull(ipv6Ula.countryCode());
        assertNull(ipv4MappedPrivate.countryCode());
        assertNull(hostname.countryCode());
        verifyNoInteractions(reader);
    }

    @Test
    void mapsIpInfoLiteResultCleanly() throws Exception {
        when(reader.get(InetAddress.getByName("143.50.1.2"), IpInfoLiteResult.class))
                .thenReturn(new IpInfoLiteResult(
                        "AS1205",
                        "uni-graz.at",
                        "University of Graz",
                        "Europe",
                        "EU",
                        "Austria",
                        "at"
                ));

        IpInfoFileProvider provider = new IpInfoFileProvider(() -> reader, null, false);
        GeoIpInfo info = provider.getIpInfo("143.50.1.2");

        assertEquals("143.50.1.2", info.ip());
        assertEquals("AT", info.countryCode());
        assertEquals("Austria", info.country());
        assertEquals(1205L, info.asn());
        assertEquals("AS1205", info.formattedAsn());
        assertEquals("uni-graz.at", info.asDomain());
        assertEquals("University of Graz", info.asName());
    }

    @Test
    void fallsBackToLocaleCountryNameWhenCountryMissing() throws Exception {
        when(reader.get(any(InetAddress.class), eq(IpInfoLiteResult.class)))
                .thenReturn(new IpInfoLiteResult("AS3320", "telekom.de", "Deutsche Telekom", null, null, null, "DE"));

        IpInfoFileProvider provider = new IpInfoFileProvider(() -> reader, null, false);
        GeoIpInfo info = provider.getIpInfo("91.114.5.9");

        assertEquals("DE", info.countryCode());
        assertEquals("Germany", info.country());
    }

    @Test
    void parsesValidAndInvalidAsns() {
        assertEquals(1205L, AsnEntity.parseAsn("AS1205"));
        assertEquals(1205L, AsnEntity.parseAsn("as1205"));
        assertEquals(1205L, AsnEntity.parseAsn("1205"));
        assertEquals(4200000001L, AsnEntity.parseAsn("AS4200000001"));
        assertNull(AsnEntity.parseAsn(""));
        assertNull(AsnEntity.parseAsn("AS-1"));
        assertNull(AsnEntity.parseAsn("AS99999999999"));
        assertNull(AsnEntity.parseAsn("not-an-asn"));
    }

    @Test
    void appliesAsnOverridesToLookupResult() throws Exception {
        when(reader.get(InetAddress.getByName("80.109.1.1"), IpInfoLiteResult.class))
                .thenReturn(new IpInfoLiteResult("AS25255", "drei.at", "==> TELE2 AUSTRIA <==", "Europe", "EU", "Austria", "AT"));
        when(reader.get(InetAddress.getByName("143.50.1.2"), IpInfoLiteResult.class))
                .thenReturn(new IpInfoLiteResult("AS1114", "uni-graz.at", "Universitaet Graz", "Europe", "EU", "Austria", "AT"));
        when(reader.get(InetAddress.getByName("91.114.5.9"), IpInfoLiteResult.class))
                .thenReturn(new IpInfoLiteResult("AS8437", "old.example", "Hutchison Drei", "Europe", "EU", "Austria", "AT"));

        Map<Long, IpInfoFileProvider.AsnOverride> overrides = Map.of(
                25255L, new IpInfoFileProvider.AsnOverride("Hutchison Drei Austria GmbH", null),
                8437L, new IpInfoFileProvider.AsnOverride(null, "drei.at")
        );

        IpInfoFileProvider provider = new IpInfoFileProvider(() -> reader, () -> overrides, null, false);

        GeoIpInfo overriddenName = provider.getIpInfo("80.109.1.1");
        assertEquals(25255L, overriddenName.asn());
        assertEquals("Hutchison Drei Austria GmbH", overriddenName.asName());
        assertEquals("drei.at", overriddenName.asDomain());

        GeoIpInfo overriddenDomain = provider.getIpInfo("91.114.5.9");
        assertEquals(8437L, overriddenDomain.asn());
        assertEquals("Hutchison Drei", overriddenDomain.asName());
        assertEquals("drei.at", overriddenDomain.asDomain());

        GeoIpInfo untouched = provider.getIpInfo("143.50.1.2");
        assertEquals("Universitaet Graz", untouched.asName());
        assertEquals("uni-graz.at", untouched.asDomain());
    }

    @Test
    void loadsAsnOverridesCsvWithCommentsQuotesAndBom(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("asn-overrides.csv");
        String csv = "\uFEFF# Comment line\n"
                + "asn,as_name,as_domain\n"
                + "\n"
                + "AS25255,Hutchison Drei Austria GmbH\n"
                + "8437,\"Hutchison Drei, \"\"Austria\"\" GmbH\",drei.at\n"
                + "AS1114,,uni-graz.at\n"
                + "invalid-line\n"
                + "AS9999,\n";
        Files.writeString(file, csv, StandardCharsets.UTF_8);

        Map<Long, IpInfoFileProvider.AsnOverride> map = IpInfoFileProviderFactory.loadAsnOverrides(file);

        assertEquals(3, map.size());
        assertEquals(new IpInfoFileProvider.AsnOverride("Hutchison Drei Austria GmbH", null), map.get(25255L));
        assertEquals(new IpInfoFileProvider.AsnOverride("Hutchison Drei, \"Austria\" GmbH", "drei.at"), map.get(8437L));
        assertEquals(new IpInfoFileProvider.AsnOverride(null, "uni-graz.at"), map.get(1114L));
    }

    @Test
    void hotReloadsAsnOverridesOnCreateModifyAndDelete(@TempDir Path tempDir) throws Exception {
        Config.Scope scope = mock(Config.Scope.class);
        when(scope.get("dbName")).thenReturn(null);
        when(scope.get(eq("dbPath"), any())).thenReturn(tempDir.toString());
        when(scope.get(eq("asnOverridesFile"), any())).thenReturn("asn-overrides.csv");
        when(scope.getLong(eq("reloadCheckIntervalSeconds"), anyLong())).thenReturn(300L);

        IpInfoFileProviderFactory factory = new IpInfoFileProviderFactory();
        factory.init(scope);

        // Initially absent -> empty map
        factory.reloadIfNeeded(true);
        assertTrue(factory.getAsnOverrides().isEmpty());

        // File created -> loaded
        Path overridesFile = tempDir.resolve("asn-overrides.csv");
        Files.writeString(overridesFile, "AS25255,Hutchison Drei Austria GmbH\n", StandardCharsets.UTF_8);
        factory.reloadIfNeeded(true);
        assertEquals(
                new IpInfoFileProvider.AsnOverride("Hutchison Drei Austria GmbH", null),
                factory.getAsnOverrides().get(25255L)
        );

        // File modified -> reloaded
        Files.writeString(overridesFile, "AS25255,Drei Austria,drei.at\n", StandardCharsets.UTF_8);
        Files.setLastModifiedTime(overridesFile, FileTime.fromMillis(System.currentTimeMillis() + 5_000L));
        factory.reloadIfNeeded(true);
        assertEquals(
                new IpInfoFileProvider.AsnOverride("Drei Austria", "drei.at"),
                factory.getAsnOverrides().get(25255L)
        );

        // File deleted -> cleared
        Files.delete(overridesFile);
        factory.reloadIfNeeded(true);
        assertTrue(factory.getAsnOverrides().isEmpty());
    }
}
