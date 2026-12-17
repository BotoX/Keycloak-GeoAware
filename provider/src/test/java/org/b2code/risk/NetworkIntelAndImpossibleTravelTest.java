package org.b2code.risk;

import org.b2code.geoip.GeoIpInfo;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.keycloak.Config;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class NetworkIntelAndImpossibleTravelTest {

    @Test
    void cidrTrieMatchesIpv4Ipv6AndIpv4Mapped() {
        CidrTrie trie = new CidrTrie();
        assertTrue(trie.addCidr("143.50.0.0/16"));
        assertTrue(trie.addCidr("185.65.134.12"));
        assertTrue(trie.addCidr("2a09:bac0::/29"));
        assertFalse(trie.addCidr("not-a-cidr"));
        assertFalse(trie.addCidr("example.com/24"));

        assertTrue(trie.contains("143.50.10.10"));
        assertTrue(trie.contains("::ffff:143.50.10.10"));
        assertTrue(trie.contains("185.65.134.12"));
        assertFalse(trie.contains("185.65.134.13"));
        assertTrue(trie.contains("2a09:bac1:1234::1"));
        assertFalse(trie.contains("2001:db8::1"));
        assertFalse(trie.contains("hostname.uni-graz.at"));
        // Hex-looking hostnames must never parse as IPs or trigger DNS lookups
        assertNull(CidrTrie.parseIpLiteral("cafe.de"));
        assertNull(CidrTrie.parseIpLiteral("dead.beef"));
        assertFalse(trie.contains("cafe.de"));
        // External feed min-prefix guardrails reject catch-all /0../7 (v4) and /0../15 (v6)
        assertFalse(trie.addCidr("0.0.0.0/0", 8, 16));
        assertFalse(trie.addCidr("10.0.0.0/7", 8, 16));
        assertFalse(trie.addCidr("::/0", 8, 16));
        assertFalse(trie.addCidr("2000::/15", 8, 16));
        assertTrue(trie.addCidr("198.51.100.0/24", 8, 16));
    }

    @Test
    void loadsFeedsFromDiskAndClassifiesTrustedRelayVpnHosting(@TempDir Path tempDir) throws Exception {
        Files.writeString(tempDir.resolve("icloud-private-relay.csv"), """
                # Apple iCloud Private Relay (+ poisoned /0 entry that must be rejected)
                0.0.0.0/0,US,US-CA,Bogus,
                104.28.10.0/24,AT,AT-6,Graz,
                2a09:bac0:1000::/48,DE,DE-BY,Munich,
                """);
        Files.writeString(tempDir.resolve("vpn-ipv4.txt"), """
                # X4BNet VPN (+ poisoned /0 entry that must be rejected)
                0.0.0.0/0
                185.65.134.0/24
                """);
        Files.writeString(tempDir.resolve("datacenter-ipv4.txt"), """
                # X4BNet Datacenter (superset of VPN + hosting)
                185.65.134.0/24
                52.10.0.0/16
                """);
        Files.writeString(tempDir.resolve("bad-asn-list.csv"), """
                ASN,Entity
                AS24940,Hetzner Online GmbH
                """);

        Config.Scope scope = mockScope(Map.of(
                "dataPath", tempDir.toString(),
                "trustedCidrs", "143.50.0.0/16",
                "trustedVpnCidrs", "10.210.0.0/16,10.214.0.0/16,143.50.16.0/24,143.50.50.0/27",
                "relayAsns", "13335,205016",
                "vpnAsns", "147049,141039"
        ));

        FileNetworkIntelProviderFactory factory = new FileNetworkIntelProviderFactory();
        factory.init(scope);
        factory.postInit(null);
        NetworkIntelProvider intel = factory.create(null);

        // Physical campus CIDR => trusted=true, trustedVpn=false
        NetworkClassification campus = intel.classify("143.50.10.10", 16509L);
        assertTrue(campus.trusted());
        assertFalse(campus.trustedVpn());
        assertEquals(RiskFlags.NONE, campus.toRiskFlags());

        // Institutional UniVPN pool (public & RFC1918 10.210/10.214 overriding 10.0.0.0/8) => trusted=true, trustedVpn=true
        NetworkClassification uniVpn = intel.classify("143.50.16.42", 1114L);
        assertTrue(uniVpn.trusted());
        assertTrue(uniVpn.trustedVpn());
        assertEquals(RiskFlags.NONE, uniVpn.toRiskFlags());

        NetworkClassification rfc1918Vpn1 = intel.classify("10.210.12.34", null);
        assertTrue(rfc1918Vpn1.trusted());
        assertTrue(rfc1918Vpn1.trustedVpn());

        NetworkClassification rfc1918Vpn2 = intel.classify("10.214.99.1", null);
        assertTrue(rfc1918Vpn2.trusted());
        assertTrue(rfc1918Vpn2.trustedVpn());

        NetworkClassification campusPrivate = intel.classify("10.20.1.5", null);
        assertTrue(campusPrivate.trusted());
        assertFalse(campusPrivate.trustedVpn());

        // Poisoned 0.0.0.0/0 in feeds must NOT match ordinary residential IPs
        NetworkClassification residential = intel.classify("80.109.10.5", 8447L);
        assertEquals(NetworkClassification.NONE, residential);

        // Apple iCloud Private Relay CIDR
        NetworkClassification appleRelay = intel.classify("104.28.10.42", 16509L);
        assertTrue(appleRelay.relay());
        assertEquals(RiskFlags.RELAY, appleRelay.toRiskFlags());

        // Cloudflare WARP & Opera Browser VPN ASNs
        NetworkClassification warp = intel.classify("172.71.10.5", 13335L);
        assertTrue(warp.relay());
        assertEquals(RiskFlags.RELAY, warp.toRiskFlags());

        NetworkClassification operaVpn = intel.classify("77.111.246.42", 205016L);
        assertTrue(operaVpn.relay());
        assertEquals(RiskFlags.RELAY, operaVpn.toRiskFlags());

        // Configured commercial VPN ASN (PacketHub / NordVPN) even if IP isn't in vpn-ipv4.txt
        NetworkClassification nordVpn = intel.classify("187.14.248.77", 147049L);
        assertTrue(nordVpn.vpn());
        assertFalse(nordVpn.hosting());
        assertEquals(RiskFlags.VPN, nordVpn.toRiskFlags());

        // Commercial VPN in X4BNet (also in datacenter-ipv4.txt) => tagged VPN cleanly (no redundant hosting CIDR)
        NetworkClassification vpnOnly = intel.classify("185.65.134.55", 9009L);
        assertTrue(vpnOnly.vpn());
        assertFalse(vpnOnly.hosting());
        assertEquals(RiskFlags.VPN, vpnOnly.toRiskFlags());

        // Non-VPN datacenter CIDR (AWS range from datacenter-ipv4.txt)
        NetworkClassification aws = intel.classify("52.10.1.1", 16509L);
        assertFalse(aws.vpn());
        assertTrue(aws.hosting());
        assertEquals(RiskFlags.HOSTING, aws.toRiskFlags());

        // Optional custom ASN override (bad-asn-list.csv)
        NetworkClassification hetzner = intel.classify("116.202.1.5", 24940L);
        assertFalse(hetzner.vpn());
        assertTrue(hetzner.hosting());
        assertEquals(RiskFlags.HOSTING, hetzner.toRiskFlags());
    }

    @Test
    void countryGeoBoundingBoxesAreValidAndDistancesMatchGeography() {
        assertTrue(CountryGeo.allBoxes().size() >= 230);
        CountryGeo.allBoxes().forEach((cc, boxes) -> {
            assertEquals(2, cc.length(), "Invalid ISO-2 code: " + cc);
            assertTrue(boxes.length >= 1, "Empty boxes for " + cc);
            for (CountryGeo.Box box : boxes) {
                assertTrue(box.minLat() >= -90.0 && box.maxLat() <= 90.0 && box.minLat() <= box.maxLat(),
                        "Invalid lat bounds for " + cc + ": " + box);
                assertTrue(box.minLon() >= -180.0 && box.maxLon() <= 180.0 && box.minLon() <= box.maxLon(),
                        "Invalid lon bounds for " + cc + ": " + box);
            }
            assertEquals(0.0, CountryGeo.minDistanceKm(cc, cc), 0.001);
        });

        // Symmetry
        assertEquals(CountryGeo.minDistanceKm("AT", "US"), CountryGeo.minDistanceKm("US", "AT"), 0.001);
        assertEquals(CountryGeo.minDistanceKm("AT", "JP"), CountryGeo.minDistanceKm("JP", "AT"), 0.001);

        // Regional & intercontinental distance sanity checks
        assertTrue(CountryGeo.minDistanceKm("AT", "HR") < 200.0, "AT-HR should be short border hop");
        double atGb = CountryGeo.minDistanceKm("AT", "GB");
        assertTrue(atGb > 550.0 && atGb < 1000.0, "AT-GB expected ~700km, got " + atGb);
        double atSe = CountryGeo.minDistanceKm("AT", "SE");
        assertTrue(atSe > 600.0 && atSe < 1000.0, "AT-SE expected ~705km, got " + atSe);
        double atTr = CountryGeo.minDistanceKm("AT", "TR");
        assertTrue(atTr > 700.0 && atTr < 1200.0, "AT-TR expected ~880km, got " + atTr);
        double atRu = CountryGeo.minDistanceKm("AT", "RU");
        assertTrue(atRu > 550.0 && atRu < 850.0, "AT-RU expected ~613km (split Kaliningrad/EU RU), got " + atRu);
        double atUs = CountryGeo.minDistanceKm("AT", "US");
        assertTrue(atUs > 5000.0 && atUs < 7000.0, "AT-US expected ~5650km, got " + atUs);
        double atJp = CountryGeo.minDistanceKm("AT", "JP");
        assertTrue(atJp > 7000.0 && atJp < 9500.0, "AT-JP expected ~7800km, got " + atJp);
        double atAu = CountryGeo.minDistanceKm("AT", "AU");
        assertTrue(atAu > 10500.0 && atAu < 14000.0, "AT-AU expected ~11800km, got " + atAu);

        // Antimeridian check: Alaska (US) & Chukotka (RU) across Bering Strait are < 200km apart
        assertTrue(CountryGeo.minDistanceKm("US", "RU") < 200.0,
                "US-RU across Bering Strait should be < 200km");
        assertEquals(-1.0, CountryGeo.minDistanceKm("AT", "ZZ"));
    }

    @Test
    void physicsAndContextAwareImpossibleTravelWorksAcrossAllScenarios(@TempDir Path tempDir) throws Exception {
        Files.writeString(tempDir.resolve("icloud-private-relay.csv"), "104.28.10.0/24,US,US-CA,San Jose,\n");
        Files.writeString(tempDir.resolve("vpn-ipv4.txt"), "185.65.134.0/24\n");
        Files.writeString(tempDir.resolve("datacenter-ipv4.txt"), "52.10.0.0/16\n");

        FileNetworkIntelProviderFactory factory = new FileNetworkIntelProviderFactory();
        factory.init(mockScope(Map.of(
                "dataPath", tempDir.toString(),
                "trustedCidrs", "143.50.0.0/16",
                "trustedVpnCidrs", "143.50.16.0/24",
                "trustedAsns", "1114"
        )));
        factory.postInit(null);
        NetworkIntelProvider intel = factory.create(null);
        ImpossibleTravelPolicy policy = intel.getImpossibleTravelPolicy();

        UserAgentEntity uaLaptop = UserAgentEntity.from("Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0", null);
        UserAgentEntity uaPhone = UserAgentEntity.from("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Safari/604.1", null);
        DeviceFingerprint fpLaptop = DeviceFingerprint.from(uaLaptop);
        DeviceFingerprint fpPhone = DeviceFingerprint.from(uaPhone);

        Instant now = Instant.parse("2026-12-16T22:00:00Z");
        LoginRecordEntity prevAt20m = LoginRecordEntity.builder()
                .id(1L)
                .userId("user-1")
                .time(now.minus(20, ChronoUnit.MINUTES))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .asn(AsnEntity.builder().asn(8447L).build())
                .userAgent(uaLaptop)
                .riskFlags(RiskFlags.NONE)
                .build();

        // 1. AT -> US residential in 20 min (different device, unfamiliar) => IMPOSSIBLE TRAVEL
        GeoIpInfo usRes = new GeoIpInfo("73.15.20.1", "US", "United States", 7922L, "comcast.net", "Comcast");
        ImpossibleTravelDetector.DetectionResult hit = ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevAt20m), intel, policy, cc -> false);
        assertTrue(hit.impossibleTravel());
        assertEquals("AT", hit.previousCountryCode());
        assertEquals(1200L, hit.deltaSeconds());
        assertTrue(hit.minDistanceKm() > 5000.0);
        assertTrue(hit.impliedSpeedKmh() > 15000.0);
        assertFalse(hit.sameDevice());
        assertFalse(hit.familiarCountry());

        // 2. Physics upgrade: AT -> US in 4 hours (240 min) STILL triggers (old 120m missed this!)
        LoginRecordEntity prevAt4h = LoginRecordEntity.builder()
                .id(2L)
                .userId("user-1")
                .time(now.minus(4, ChronoUnit.HOURS))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .userAgent(uaLaptop)
                .riskFlags(RiskFlags.NONE)
                .build();
        assertTrue(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevAt4h), intel, policy, cc -> false).impossibleTravel());

        // 3. Physics upgrade: AT -> US in 9 hours (legit transatlantic flight) => NOT flagged
        LoginRecordEntity prevAt9h = LoginRecordEntity.builder()
                .id(3L)
                .userId("user-1")
                .time(now.minus(9, ChronoUnit.HOURS))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .userAgent(uaLaptop)
                .riskFlags(RiskFlags.NONE)
                .build();
        assertFalse(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevAt9h), intel, policy, cc -> false).impossibleTravel());

        // 4. Short regional hop: AT -> HR (Graz-Zagreb, < 500 km min distance) => NOT flagged
        GeoIpInfo hrRes = new GeoIpInfo("93.136.1.10", "HR", "Croatia", 5391L, "t-com.hr", "Hrvatski Telekom");
        assertFalse(ImpossibleTravelDetector.evaluate(
                hrRes, now, intel.classify(hrRes), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        // 5. Device awareness (#2b): AT -> GB (~700 km, unfamiliar)
        //    - Different device => FLAGGED
        //    - Same exact device (< 1500 km regional) => SUPPRESSED
        GeoIpInfo gbRes = new GeoIpInfo("81.2.69.142", "GB", "United Kingdom", 5089L, "virginmedia.com", "Virgin Media");
        assertTrue(ImpossibleTravelDetector.evaluate(
                gbRes, now, intel.classify(gbRes), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());
        assertFalse(ImpossibleTravelDetector.evaluate(
                gbRes, now, intel.classify(gbRes), fpLaptop, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        // 6. Unfamiliar intercontinental (AT -> US, ~5650 km >= 1500 km) STILL flags even on same device
        assertTrue(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpLaptop, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        // 7. Historical familiarity (#2a): AT -> TR (~880 km, roaming student with >24h clean TR history)
        //    - Unfamiliar + diff device => FLAGGED
        //    - Familiar + diff device (< 3000 km) => SUPPRESSED
        GeoIpInfo trRes = new GeoIpInfo("88.240.10.5", "TR", "Turkey", 9121L, "ttnet.com.tr", "Turk Telekom");
        assertTrue(ImpossibleTravelDetector.evaluate(
                trRes, now, intel.classify(trRes), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());
        assertFalse(ImpossibleTravelDetector.evaluate(
                trRes, now, intel.classify(trRes), fpPhone, List.of(prevAt20m), intel, policy, "TR"::equals).impossibleTravel());

        // 8. Intercontinental jump (AT -> US, ~5382 km >= 3000 km) when US IS familiar:
        //    - Country familiarity + same UA alone STILL flags (protects against Chrome frozen-UA collisions!)
        assertTrue(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpLaptop, List.of(prevAt20m), intel, policy, "US"::equals).impossibleTravel());
        ImpossibleTravelDetector.DetectionResult familiarDiffDevHit = ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevAt20m), intel, policy, "US"::equals);
        assertTrue(familiarDiffDevHit.impossibleTravel());
        assertTrue(familiarDiffDevHit.familiarCountry());
        assertFalse(familiarDiffDevHit.sameDevice());

        // 8a. Intercontinental ASN-level familiarity (home-routed roaming SIM / home ISP):
        //     - Exact non-hosting ASN familiar + same device => SUPPRESSED
        //     - Multi-device anchor fallthrough guard: phone in AT (20m ago) + older laptop in AT (30m ago)
        //       does NOT fall through to older AT laptop anchor once AT->US is explained by sameDevice + familiarAsn
        //     - Different earlier country (e.g. JP 30m ago) is NOT suppressed by AT's suppression
        //     - Exact non-hosting ASN familiar + DIFFERENT device => STILL FLAGGED
        //     - Hosting/VPS IP even with familiar ASN + same device => STILL FLAGGED
        assertFalse(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpLaptop, List.of(prevAt20m), intel, policy,
                "US"::equals, (asn, cc) -> Long.valueOf(7922L).equals(asn) && "US".equals(cc)).impossibleTravel());
        LoginRecordEntity prevAtPhone20m = LoginRecordEntity.builder()
                .id(101L)
                .userId("user-1")
                .time(now.minus(20, ChronoUnit.MINUTES))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .userAgent(uaPhone)
                .riskFlags(RiskFlags.NONE)
                .build();
        LoginRecordEntity prevAtLaptop30m = LoginRecordEntity.builder()
                .id(100L)
                .userId("user-1")
                .time(now.minus(30, ChronoUnit.MINUTES))
                .ipAddress("143.50.10.10")
                .countryCode("AT")
                .userAgent(uaLaptop)
                .riskFlags(RiskFlags.NONE)
                .build();
        assertFalse(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevAtPhone20m, prevAtLaptop30m), intel, policy,
                "US"::equals, (asn, cc) -> Long.valueOf(7922L).equals(asn) && "US".equals(cc)).impossibleTravel());
        // Regional same-device suppression (<1500 km, AT->GB) also does not fall through to older AT laptop anchor
        assertFalse(ImpossibleTravelDetector.evaluate(
                gbRes, now, intel.classify(gbRes), fpPhone, List.of(prevAtPhone20m, prevAtLaptop30m), intel, policy,
                cc -> false).impossibleTravel());
        // Older anchor in a DIFFERENT country (ZA, >10000 km from US) still triggers ZA->US even when AT->US was suppressed
        LoginRecordEntity prevZaLaptop30m = LoginRecordEntity.builder()
                .id(102L)
                .userId("user-1")
                .time(now.minus(30, ChronoUnit.MINUTES))
                .ipAddress("41.13.10.5")
                .countryCode("ZA")
                .userAgent(uaLaptop)
                .riskFlags(RiskFlags.NONE)
                .build();
        assertTrue(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevAtPhone20m, prevZaLaptop30m), intel, policy,
                "US"::equals, (asn, cc) -> Long.valueOf(7922L).equals(asn) && "US".equals(cc)).impossibleTravel());
        assertTrue(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevAt20m), intel, policy,
                "US"::equals, (asn, cc) -> Long.valueOf(7922L).equals(asn) && "US".equals(cc)).impossibleTravel());
        GeoIpInfo usHosting = new GeoIpInfo("52.10.5.6", "US", "United States", 16509L, "amazonaws.com", "Amazon");
        assertTrue(ImpossibleTravelDetector.evaluate(
                usHosting, now, intel.classify(usHosting), fpLaptop, List.of(prevAt20m), intel, policy,
                "US"::equals, (asn, cc) -> Long.valueOf(16509L).equals(asn) && "US".equals(cc)).impossibleTravel());

        // 8b. Default relay/VPN ASNs (Opera AS205016, PacketHub/NordVPN AS147049) are excluded from impossible travel
        GeoIpInfo usOpera = new GeoIpInfo("77.111.246.42", "US", "United States", 205016L, "opera.com", "Opera Software");
        assertTrue(intel.classify(usOpera).relay());
        assertFalse(ImpossibleTravelDetector.evaluate(
                usOpera, now, intel.classify(usOpera), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        GeoIpInfo usNord = new GeoIpInfo("187.14.248.77", "US", "United States", 147049L, "packethub.net", "PacketHub");
        assertTrue(intel.classify(usNord).vpn());
        assertFalse(ImpossibleTravelDetector.evaluate(
                usNord, now, intel.classify(usNord), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        // 8b. Split RU box: AT -> RU (20 min, different device) is now detected!
        GeoIpInfo ruRes = new GeoIpInfo("95.165.10.1", "RU", "Russia", 12389L, "rt.ru", "Rostelecom");
        assertTrue(ImpossibleTravelDetector.evaluate(
                ruRes, now, intel.classify(ruRes), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        // 8c. Hosting/VPS jumps are NEVER suppressed by same-device UA match, familiarity, or ignoredTargetCountries
        GeoIpInfo gbHosting = new GeoIpInfo("52.10.5.5", "GB", "United Kingdom", 16509L, "amazonaws.com", "Amazon");
        assertTrue(ImpossibleTravelDetector.evaluate(
                gbHosting, now, intel.classify(gbHosting), fpLaptop, List.of(prevAt20m), intel, policy, "GB"::equals).impossibleTravel());

        // 9. Benign exclusions: commercial VPN, Apple Relay, neighbors, UniVPN pool, residential ignored target (AT)
        GeoIpInfo usVpn = new GeoIpInfo("185.65.134.10", "US", "United States", 9009L, "m247.com", "M247");
        assertFalse(ImpossibleTravelDetector.evaluate(
                usVpn, now, intel.classify(usVpn), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());
        assertTrue(intel.classify(usVpn).vpn());

        GeoIpInfo usRelay = new GeoIpInfo("104.28.10.22", "US", "United States", 714L, "apple.com", "Apple");
        assertFalse(ImpossibleTravelDetector.evaluate(
                usRelay, now, intel.classify(usRelay), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        GeoIpInfo siRes = new GeoIpInfo("89.212.1.5", "SI", "Slovenia", 34779L, "t-2.net", "T-2");
        assertFalse(ImpossibleTravelDetector.evaluate(
                siRes, now, intel.classify(siRes), fpPhone, List.of(prevAt20m), intel, policy, cc -> false).impossibleTravel());

        // Physical campus office PC (143.50.10.10, AS1114) IS a valid AT anchor => Campus -> US in 5 min IS FLAGGED!
        LoginRecordEntity prevCampus = LoginRecordEntity.builder()
                .id(4L)
                .userId("user-1")
                .time(now.minus(5, ChronoUnit.MINUTES))
                .ipAddress("143.50.10.10")
                .countryCode("AT")
                .asn(AsnEntity.builder().asn(1114L).build())
                .userAgent(uaLaptop)
                .riskFlags(RiskFlags.NONE)
                .build();
        assertTrue(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevCampus), intel, policy, cc -> false).impossibleTravel());

        // Institutional UniVPN pool (143.50.16.42, AS1114) IS excluded as both anchor and target
        LoginRecordEntity prevUniVpn = LoginRecordEntity.builder()
                .id(41L)
                .userId("user-1")
                .time(now.minus(5, ChronoUnit.MINUTES))
                .ipAddress("143.50.16.42")
                .countryCode("AT")
                .asn(AsnEntity.builder().asn(1114L).build())
                .userAgent(uaLaptop)
                .riskFlags(RiskFlags.NONE)
                .build();
        assertFalse(ImpossibleTravelDetector.evaluate(
                usRes, now, intel.classify(usRes), fpPhone, List.of(prevUniVpn), intel, policy, cc -> false).impossibleTravel());

        // Foreign Wi-Fi (US) -> Austrian roaming SIM (AT residential, default ignored target) => suppressed
        LoginRecordEntity prevUs = LoginRecordEntity.builder()
                .id(5L)
                .userId("user-1")
                .time(now.minus(10, ChronoUnit.MINUTES))
                .ipAddress("73.15.20.1")
                .countryCode("US")
                .userAgent(uaPhone)
                .riskFlags(RiskFlags.NONE)
                .build();
        GeoIpInfo atMobile = new GeoIpInfo("80.109.10.5", "AT", "Austria", 8447L, "a1.net", "A1 Telekom Austria");
        assertFalse(ImpossibleTravelDetector.evaluate(
                atMobile, now, intel.classify(atMobile), fpLaptop, List.of(prevUs), intel, policy, cc -> false).impossibleTravel());

        // Foreign Wi-Fi (US) -> Austrian hosting/VPS IP => NOT suppressed by ignoredTargetCountries
        GeoIpInfo atHosting = new GeoIpInfo("52.10.9.9", "AT", "Austria", 16509L, "amazonaws.com", "Amazon");
        assertTrue(ImpossibleTravelDetector.evaluate(
                atHosting, now, intel.classify(atHosting), fpLaptop, List.of(prevUs), intel, policy, cc -> false).impossibleTravel());
    }

    @Test
    void cryptographicDeviceCookieBeatsFrozenUaCollisionsSurvivesBrowserUpdatesAndBlocksSharedDevices(@TempDir Path tempDir) {
        FileNetworkIntelProviderFactory factory = new FileNetworkIntelProviderFactory();
        factory.init(mockScope(Map.of(
                "dataPath", tempDir.toString(),
                "ignoredTargetCountries", "AT"
        )));
        NetworkIntelProvider intel = factory.create(null);
        ImpossibleTravelPolicy policy = intel.getImpossibleTravelPolicy();
        Instant now = Instant.parse("2026-12-17T12:00:00Z");

        byte[] devVictim = org.b2code.loginhistory.DeviceCookieHelper.parseHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        byte[] devAttacker = org.b2code.loginhistory.DeviceCookieHelper.parseHex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        byte[] devKiosk = org.b2code.loginhistory.DeviceCookieHelper.parseHex("cccccccccccccccccccccccccccccccc");

        String frozenChrome130 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0";
        String frozenChrome131 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0";
        UserAgentEntity ua130 = UserAgentEntity.from(frozenChrome130, null);

        // Previous login in AT with victim's browser cookie
        LoginRecordEntity prevAtWithCookie = LoginRecordEntity.builder()
                .id(101L)
                .userId("user-1")
                .time(now.minus(20, ChronoUnit.MINUTES))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .userAgent(ua130)
                .deviceId(devVictim)
                .riskFlags(RiskFlags.NONE)
                .build();

        // 1. Frozen-UA collision killed: attacker in GB (unfamiliar, ~830 km < 1500 km) uses IDENTICAL frozen
        //    Windows+Chrome UA but NO cookie (or a different cookie) => sameDevice MUST be false => FLAGGED!
        GeoIpInfo gbRes = new GeoIpInfo("81.2.69.142", "GB", "United Kingdom", 2856L, "bt.com", "BT");
        DeviceFingerprint attackerNoCookie = DeviceFingerprint.from(frozenChrome130, null, null, false);
        DeviceFingerprint attackerOtherCookie = DeviceFingerprint.from(frozenChrome130, null, devAttacker, false);

        assertTrue(ImpossibleTravelDetector.evaluate(
                gbRes, now, intel.classify(gbRes), attackerNoCookie, List.of(prevAtWithCookie), intel, policy,
                cc -> false, (asn, cc) -> false, () -> false).impossibleTravel(),
                "Fresh browser without cookie must NOT match previous login with cookie even when frozen UA is identical");
        assertTrue(ImpossibleTravelDetector.evaluate(
                gbRes, now, intel.classify(gbRes), attackerOtherCookie, List.of(prevAtWithCookie), intel, policy,
                cc -> false, (asn, cc) -> false, () -> false).impossibleTravel(),
                "Different device cookie must NOT match previous login even when frozen UA is identical");

        // 2. Survives browser version update: victim's Chrome updates 130 -> 131 with SAME cookie devVictim =>
        //    sameDevice is TRUE => regional hop AT -> GB (< 1500 km) is suppressed!
        DeviceFingerprint victimUpdatedBrowser = DeviceFingerprint.from(frozenChrome131, null, devVictim, false);
        assertFalse(ImpossibleTravelDetector.evaluate(
                gbRes, now, intel.classify(gbRes), victimUpdatedBrowser, List.of(prevAtWithCookie), intel, policy,
                cc -> false, (asn, cc) -> false, () -> false).impossibleTravel(),
                "Matching personal device cookie must survive browser version upgrades");

        // 3. Shared/kiosk PC never suppresses: even if devKiosk == devKiosk, sharedDevice=true forces sameDevice=false
        LoginRecordEntity prevKiosk = LoginRecordEntity.builder()
                .id(102L)
                .userId("user-1")
                .time(now.minus(20, ChronoUnit.MINUTES))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .userAgent(ua130)
                .deviceId(devKiosk)
                .riskFlags(RiskFlags.NONE)
                .build();
        DeviceFingerprint sharedKioskFp = DeviceFingerprint.from(frozenChrome130, null, devKiosk, true);
        assertTrue(ImpossibleTravelDetector.evaluate(
                gbRes, now, intel.classify(gbRes), sharedKioskFp, List.of(prevKiosk), intel, policy,
                cc -> false, (asn, cc) -> false, () -> true).impossibleTravel(),
                "Shared/kiosk device must never be treated as a personal device");

        // 4. Intercontinental familiar country (>= 3000 km):
        //    - Known personal device cookie + non-hosting IP => SUPPRESSED even on a new residential ASN
        //    - Hosting/VPS IP (infostealer replay from cloud) => STILL FLAGGED!
        //    - Unfamiliar destination country (infostealer replay from residential proxy in new country) => STILL FLAGGED!
        //    - Brand-new cookie (familiarDeviceLookup=false) + unfamiliar ASN => STILL FLAGGED!
        GeoIpInfo usResNewAsn = new GeoIpInfo("73.15.20.1", "US", "United States", 7922L, "comcast.net", "Comcast");
        GeoIpInfo usHosting = new GeoIpInfo("52.10.9.9", "US", "United States", 16509L, "amazonaws.com", "Amazon");
        NetworkClassification hostingClass = new NetworkClassification(false, false, false, false, true);

        assertFalse(ImpossibleTravelDetector.evaluate(
                usResNewAsn, now, NetworkClassification.NONE, victimUpdatedBrowser, List.of(prevAtWithCookie), intel, policy,
                cc -> "US".equals(cc), (asn, cc) -> false, () -> true).impossibleTravel(),
                "Known personal device cookie in familiar non-hosting country should suppress intercontinental false positive");

        assertTrue(ImpossibleTravelDetector.evaluate(
                usHosting, now, hostingClass, victimUpdatedBrowser, List.of(prevAtWithCookie), intel, policy,
                cc -> "US".equals(cc), (asn, cc) -> true, () -> true).impossibleTravel(),
                "Hosting/VPS IP must STILL be flagged even with matching personal device cookie (infostealer protection)");

        assertTrue(ImpossibleTravelDetector.evaluate(
                usResNewAsn, now, NetworkClassification.NONE, victimUpdatedBrowser, List.of(prevAtWithCookie), intel, policy,
                cc -> false, (asn, cc) -> false, () -> true).impossibleTravel(),
                "Unfamiliar intercontinental country must STILL be flagged even with matching personal cookie");

        assertTrue(ImpossibleTravelDetector.evaluate(
                usResNewAsn, now, NetworkClassification.NONE, victimUpdatedBrowser, List.of(prevAtWithCookie), intel, policy,
                cc -> "US".equals(cc), (asn, cc) -> false, () -> false).impossibleTravel(),
                "Cookie without >24h clean history must NOT suppress intercontinental jump on unfamiliar ASN");

        // 5. Graceful migration fallback: previous row has deviceId == null (pre-upgrade) => falls back to UA_HASH
        LoginRecordEntity prevLegacyNullCookie = LoginRecordEntity.builder()
                .id(103L)
                .userId("user-1")
                .time(now.minus(20, ChronoUnit.MINUTES))
                .ipAddress("80.109.10.5")
                .countryCode("AT")
                .userAgent(ua130)
                .deviceId(null)
                .riskFlags(RiskFlags.NONE)
                .build();
        assertFalse(ImpossibleTravelDetector.evaluate(
                gbRes, now, NetworkClassification.NONE, attackerNoCookie, List.of(prevLegacyNullCookie), intel, policy,
                cc -> false, (asn, cc) -> false, () -> false).impossibleTravel(),
                "Pre-upgrade rows with NULL deviceId must fall back gracefully to UA hash matching");
    }

    private static Config.Scope mockScope(Map<String, String> values) {
        Config.Scope scope = mock(Config.Scope.class);
        when(scope.get(anyString())).thenAnswer(inv -> values.get(inv.getArgument(0)));
        when(scope.get(anyString(), any())).thenAnswer(inv -> values.getOrDefault(inv.getArgument(0), inv.getArgument(1)));
        when(scope.getInt(anyString(), anyInt())).thenAnswer(inv -> {
            String v = values.get(inv.getArgument(0));
            return v != null ? Integer.parseInt(v) : inv.getArgument(1);
        });
        when(scope.getLong(anyString(), anyLong())).thenAnswer(inv -> {
            String v = values.get(inv.getArgument(0));
            return v != null ? Long.parseLong(v) : inv.getArgument(1);
        });
        return scope;
    }
}
