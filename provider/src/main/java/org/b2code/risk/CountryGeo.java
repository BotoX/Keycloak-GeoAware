package org.b2code.risk;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Static mainland bounding-box geometry for ISO 3166-1 alpha-2 country codes,
 * used to compute conservative minimum border-to-border great-circle distances
 * without requiring a city-level GeoIP database.
 */
public final class CountryGeo {

    private static final double EARTH_RADIUS_KM = 6371.0088;

    public record Box(double minLat, double maxLat, double minLon, double maxLon) {
    }

    private static final Map<String, Box[]> COUNTRY_BOXES = buildBoxes();

    private CountryGeo() {
    }

    public static String normalize(String countryCode) {
        if (countryCode == null || countryCode.isBlank()) {
            return null;
        }
        return countryCode.trim().toUpperCase(Locale.ROOT);
    }

    public static boolean hasCountry(String countryCode) {
        String normalized = normalize(countryCode);
        return normalized != null && COUNTRY_BOXES.containsKey(normalized);
    }

    /**
     * Returns the conservative minimum great-circle distance in kilometers between the
     * bounding boxes of two ISO-2 country codes, or {@code -1.0} if either code is unknown.
     */
    public static double minDistanceKm(String countryA, String countryB) {
        String a = normalize(countryA);
        String b = normalize(countryB);
        if (a == null || b == null) {
            return -1.0;
        }
        if (a.equals(b)) {
            return 0.0;
        }
        Box[] boxesA = COUNTRY_BOXES.get(a);
        Box[] boxesB = COUNTRY_BOXES.get(b);
        if (boxesA == null || boxesB == null) {
            return -1.0;
        }
        double best = Double.POSITIVE_INFINITY;
        for (Box ba : boxesA) {
            for (Box bb : boxesB) {
                double d = minBoxDistanceKm(ba, bb);
                if (d < best) {
                    best = d;
                    if (best == 0.0) {
                        return 0.0;
                    }
                }
            }
        }
        return best;
    }

    static double minBoxDistanceKm(Box a, Box b) {
        boolean latOverlap = a.maxLat >= b.minLat && b.maxLat >= a.minLat;
        boolean lonOverlap = a.maxLon >= b.minLon && b.maxLon >= a.minLon;
        if (latOverlap && lonOverlap) {
            return 0.0;
        }

        double deltaLon;
        if (lonOverlap) {
            deltaLon = 0.0;
        } else if (a.maxLon < b.minLon) {
            double direct = b.minLon - a.maxLon;
            double wrap = 360.0 - (b.maxLon - a.minLon);
            deltaLon = Math.max(0.0, Math.min(direct, wrap));
        } else {
            double direct = a.minLon - b.maxLon;
            double wrap = 360.0 - (a.maxLon - b.minLon);
            deltaLon = Math.max(0.0, Math.min(direct, wrap));
        }

        if (deltaLon == 0.0) {
            double lat1 = a.maxLat < b.minLat ? a.maxLat : a.minLat;
            double lat2 = a.maxLat < b.minLat ? b.minLat : b.maxLat;
            return haversineKm(lat1, 0.0, lat2, 0.0);
        }

        double best;
        if (latOverlap) {
            double low = Math.max(a.minLat, b.minLat);
            double high = Math.min(a.maxLat, b.maxLat);
            double polewardLat = Math.abs(high) >= Math.abs(low) ? high : low;
            best = haversineKm(polewardLat, 0.0, polewardLat, deltaLon);
        } else {
            double closestLatA = a.maxLat < b.minLat ? a.maxLat : a.minLat;
            double closestLatB = a.maxLat < b.minLat ? b.minLat : b.maxLat;
            best = haversineKm(closestLatA, 0.0, closestLatB, deltaLon);
        }

        // Also check all 4x4 corner pairs so trans-polar great-circle arcs never overestimate distance.
        double[] latsA = {a.minLat, a.maxLat};
        double[] lonsA = {a.minLon, a.maxLon};
        double[] latsB = {b.minLat, b.maxLat};
        double[] lonsB = {b.minLon, b.maxLon};
        for (double la : latsA) {
            for (double loa : lonsA) {
                for (double lb : latsB) {
                    for (double lob : lonsB) {
                        double d = haversineKm(la, loa, lb, lob);
                        if (d < best) {
                            best = d;
                        }
                    }
                }
            }
        }
        return best;
    }

    static double haversineKm(double lat1Deg, double lon1Deg, double lat2Deg, double lon2Deg) {
        double lat1 = Math.toRadians(lat1Deg);
        double lat2 = Math.toRadians(lat2Deg);
        double dLat = Math.toRadians(lat2Deg - lat1Deg);
        double dLon = Math.toRadians(lon2Deg - lon1Deg);
        double sinLat = Math.sin(dLat / 2.0);
        double sinLon = Math.sin(dLon / 2.0);
        double h = sinLat * sinLat + Math.cos(lat1) * Math.cos(lat2) * sinLon * sinLon;
        return 2.0 * EARTH_RADIUS_KM * Math.asin(Math.min(1.0, Math.sqrt(h)));
    }

    static Map<String, Box[]> allBoxes() {
        return COUNTRY_BOXES;
    }

    private static void put(Map<String, Box[]> m, String cc, double minLat, double maxLat, double minLon, double maxLon) {
        m.put(cc, new Box[]{new Box(minLat, maxLat, minLon, maxLon)});
    }

    private static void putMulti(Map<String, Box[]> m, String cc, Box... boxes) {
        m.put(cc, boxes);
    }

    private static Map<String, Box[]> buildBoxes() {
        Map<String, Box[]> m = new HashMap<>(256);

        // Europe
        put(m, "AD", 42.43, 42.66, 1.41, 1.79);
        put(m, "AL", 39.64, 42.66, 19.26, 21.06);
        putMulti(m, "AT",
                new Box(46.80, 47.70, 9.53, 13.00),   // Vorarlberg & Tyrol
                new Box(46.37, 49.02, 12.10, 17.16)); // Salzburg to Burgenland
        put(m, "AX", 59.80, 60.50, 19.50, 21.30);
        put(m, "BA", 42.56, 45.28, 15.72, 19.62);
        put(m, "BE", 49.50, 51.51, 2.55, 6.41);
        put(m, "BG", 41.24, 44.22, 22.36, 28.61);
        put(m, "BY", 51.26, 56.17, 23.18, 32.78);
        put(m, "CH", 45.82, 47.81, 5.96, 10.49);
        put(m, "CY", 34.63, 35.71, 32.27, 34.60);
        put(m, "CZ", 48.55, 51.06, 12.09, 18.86);
        put(m, "DE", 47.27, 55.06, 5.87, 15.04);
        put(m, "DK", 54.56, 57.75, 8.07, 15.19);
        put(m, "EE", 57.51, 59.68, 21.77, 28.21);
        putMulti(m, "ES",
                new Box(36.00, 43.79, -9.30, 4.33),    // Mainland + Balearics
                new Box(27.64, 29.42, -18.17, -13.41)); // Canary Islands
        put(m, "FI", 59.81, 70.09, 20.55, 31.59);
        put(m, "FO", 61.39, 62.40, -7.69, -6.26);
        put(m, "FR", 41.33, 51.09, -5.14, 9.56);
        put(m, "GB", 49.96, 60.86, -8.18, 1.76);
        put(m, "GG", 49.40, 49.74, -2.68, -2.16);
        put(m, "GI", 36.11, 36.16, -5.37, -5.33);
        put(m, "GR", 34.80, 41.75, 19.37, 28.25);
        putMulti(m, "HR",
                new Box(45.10, 46.55, 13.49, 19.45),  // Continental Croatia
                new Box(42.39, 45.20, 13.49, 18.55)); // Istria & Dalmatia
        put(m, "HU", 45.74, 48.59, 16.11, 22.90);
        put(m, "IE", 51.42, 55.44, -10.48, -6.00);
        put(m, "IM", 54.05, 54.42, -4.80, -4.31);
        put(m, "IS", 63.39, 66.54, -24.54, -13.49);
        putMulti(m, "IT",
                new Box(43.50, 47.09, 6.63, 13.90),  // Northern Italy
                new Box(36.65, 44.00, 8.13, 18.52)); // Central/South + Islands
        put(m, "JE", 49.16, 49.26, -2.26, -2.01);
        put(m, "LI", 47.05, 47.27, 9.47, 9.64);
        put(m, "LT", 53.90, 56.45, 20.95, 26.84);
        put(m, "LU", 49.45, 50.18, 5.74, 6.53);
        put(m, "LV", 55.67, 58.09, 20.97, 28.24);
        put(m, "MC", 43.72, 43.75, 7.41, 7.44);
        put(m, "MD", 45.47, 48.49, 26.62, 30.16);
        put(m, "ME", 41.85, 43.56, 18.43, 20.36);
        put(m, "MK", 40.85, 42.37, 20.45, 23.03);
        put(m, "MT", 35.80, 36.08, 14.18, 14.58);
        put(m, "NL", 50.75, 53.55, 3.36, 7.23);
        putMulti(m, "NO",
                new Box(57.96, 64.50, 4.50, 12.60),   // Southern Norway
                new Box(64.00, 71.19, 10.50, 31.17)); // Northern Norway
        put(m, "PL", 49.00, 54.84, 14.12, 24.15);
        putMulti(m, "PT",
                new Box(36.96, 42.15, -9.50, -6.19),    // Mainland
                new Box(32.63, 39.73, -31.27, -16.28)); // Azores & Madeira
        put(m, "RO", 43.62, 48.27, 20.26, 29.71);
        put(m, "RS", 42.23, 46.19, 18.85, 23.01);
        putMulti(m, "RU",
                new Box(54.32, 55.30, 19.64, 22.89),      // Kaliningrad Oblast
                new Box(50.00, 70.00, 27.30, 60.00),      // European Russia
                new Box(41.19, 50.50, 36.60, 49.00),      // Southern Russia & Caucasus
                new Box(42.30, 77.72, 60.00, 180.00),     // Siberia & Far East
                new Box(64.00, 71.60, -180.00, -169.05)); // Chukotka east of 180
        putMulti(m, "SE",
                new Box(55.34, 62.50, 11.11, 19.20),  // Southern Sweden
                new Box(62.00, 69.06, 12.10, 24.17)); // Northern Sweden
        put(m, "SI", 45.42, 46.88, 13.38, 16.61);
        put(m, "SJ", 74.30, 80.83, 10.50, 33.50);
        put(m, "SK", 47.73, 49.61, 16.83, 22.57);
        put(m, "SM", 43.89, 43.99, 12.40, 12.52);
        put(m, "UA", 44.39, 52.38, 22.14, 40.23);
        put(m, "VA", 41.90, 41.91, 12.44, 12.46);
        put(m, "XK", 41.86, 43.27, 20.01, 21.79);

        // North & Central America + Caribbean
        put(m, "AG", 16.99, 17.73, -61.91, -61.66);
        put(m, "AI", 18.16, 18.29, -63.17, -62.96);
        put(m, "AW", 12.41, 12.62, -70.06, -69.87);
        put(m, "BB", 13.04, 13.34, -59.65, -59.42);
        put(m, "BL", 17.87, 17.93, -62.87, -62.78);
        put(m, "BM", 32.25, 32.39, -64.89, -64.65);
        put(m, "BQ", 12.02, 17.65, -68.42, -62.94);
        put(m, "BS", 20.91, 27.27, -79.31, -72.71);
        put(m, "BZ", 15.89, 18.50, -89.22, -87.49);
        putMulti(m, "CA",
                new Box(41.68, 70.00, -141.00, -52.62),
                new Box(70.00, 83.11, -125.50, -61.00));
        put(m, "CR", 8.04, 11.22, -85.95, -82.55);
        put(m, "CU", 19.83, 23.28, -84.95, -74.13);
        put(m, "CW", 12.03, 12.39, -69.16, -68.73);
        put(m, "DM", 15.20, 15.64, -61.48, -61.24);
        put(m, "DO", 17.47, 19.93, -72.00, -68.32);
        put(m, "GD", 11.98, 12.53, -61.80, -61.37);
        put(m, "GL", 59.78, 83.63, -73.04, -11.31);
        put(m, "GP", 15.83, 16.51, -61.81, -61.00);
        put(m, "GT", 13.74, 17.82, -92.23, -88.23);
        put(m, "HN", 12.98, 16.51, -89.35, -83.13);
        put(m, "HT", 18.02, 20.09, -74.48, -71.62);
        put(m, "JM", 17.70, 18.53, -78.37, -76.18);
        put(m, "KN", 17.09, 17.42, -62.87, -62.54);
        put(m, "KY", 19.26, 19.76, -81.42, -79.72);
        put(m, "LC", 13.71, 14.11, -61.08, -60.87);
        put(m, "MF", 18.04, 18.13, -63.16, -63.01);
        put(m, "MQ", 14.39, 14.88, -61.23, -60.81);
        put(m, "MS", 16.67, 16.82, -62.24, -62.14);
        put(m, "MX", 14.53, 32.72, -117.13, -86.71);
        put(m, "NI", 10.71, 15.03, -87.69, -82.73);
        put(m, "PA", 7.20, 9.65, -83.05, -77.17);
        put(m, "PM", 46.75, 47.14, -56.41, -56.13);
        put(m, "PR", 17.92, 18.52, -67.95, -65.22);
        put(m, "SV", 13.15, 14.45, -90.13, -87.69);
        put(m, "SX", 18.00, 18.06, -63.14, -63.01);
        put(m, "TC", 21.17, 21.96, -72.48, -71.12);
        put(m, "TT", 10.04, 11.35, -61.93, -60.52);
        putMulti(m, "US",
                new Box(24.52, 49.38, -124.77, -66.95),  // Contiguous US
                new Box(51.21, 71.39, -179.15, -129.98), // Alaska
                new Box(18.91, 22.24, -160.25, -154.81)); // Hawaii
        put(m, "VC", 12.58, 13.38, -61.46, -61.11);
        put(m, "VG", 18.30, 18.75, -64.78, -64.27);
        put(m, "VI", 17.67, 18.41, -65.09, -64.56);

        // South America
        put(m, "AR", -55.06, -21.78, -73.56, -53.64);
        put(m, "BO", -22.90, -9.68, -69.64, -57.45);
        put(m, "BR", -33.75, 5.27, -73.99, -34.79);
        putMulti(m, "CL",
                new Box(-36.00, -17.50, -73.60, -67.00),
                new Box(-55.98, -35.50, -75.64, -66.42));
        put(m, "CO", -4.23, 12.46, -79.00, -66.87);
        put(m, "EC", -5.01, 1.44, -81.08, -75.19);
        put(m, "FK", -52.46, -51.01, -61.34, -57.71);
        put(m, "GF", 2.11, 5.75, -54.60, -51.63);
        put(m, "GY", 1.18, 8.56, -61.40, -56.48);
        put(m, "PE", -18.35, -0.04, -81.33, -68.65);
        put(m, "PY", -27.61, -19.29, -62.65, -54.26);
        put(m, "SR", 1.83, 6.01, -58.07, -53.98);
        put(m, "UY", -34.97, -30.09, -58.44, -53.09);
        put(m, "VE", 0.65, 12.20, -73.35, -59.80);

        // Asia & Middle East
        put(m, "AE", 22.63, 26.08, 51.58, 56.38);
        put(m, "AF", 29.38, 38.49, 60.48, 74.89);
        put(m, "AM", 38.84, 41.30, 43.45, 46.63);
        put(m, "AZ", 38.39, 41.91, 44.76, 50.62);
        put(m, "BD", 20.74, 26.63, 88.01, 92.67);
        put(m, "BH", 25.79, 26.29, 50.45, 50.82);
        put(m, "BN", 4.00, 5.05, 114.07, 115.36);
        put(m, "BT", 26.70, 28.33, 88.75, 92.13);
        put(m, "CC", -12.21, -11.82, 96.81, 96.93);
        put(m, "CN", 18.16, 53.56, 73.50, 134.77);
        put(m, "CX", -10.57, -10.41, 105.53, 105.71);
        put(m, "GE", 41.05, 43.59, 40.01, 46.72);
        put(m, "HK", 22.15, 22.56, 113.84, 114.44);
        put(m, "ID", -11.01, 5.91, 95.01, 141.02);
        put(m, "IL", 29.49, 33.34, 34.27, 35.90);
        put(m, "IN", 6.75, 35.51, 68.16, 97.40);
        put(m, "IO", -7.44, -5.24, 71.25, 72.50);
        put(m, "IQ", 29.06, 37.38, 38.79, 48.57);
        put(m, "IR", 25.06, 39.78, 44.03, 63.33);
        put(m, "JO", 29.19, 33.37, 34.96, 39.30);
        putMulti(m, "JP",
                new Box(30.90, 45.52, 129.50, 145.82),  // Main islands
                new Box(24.04, 30.90, 122.93, 131.33)); // Ryukyu Islands
        put(m, "KG", 39.17, 43.27, 69.26, 80.28);
        put(m, "KH", 10.41, 14.69, 102.33, 107.63);
        put(m, "KP", 37.67, 43.01, 124.32, 130.67);
        put(m, "KR", 33.11, 38.61, 124.61, 130.93);
        put(m, "KW", 28.52, 30.10, 46.55, 48.43);
        put(m, "KZ", 40.57, 55.44, 46.49, 87.31);
        put(m, "LA", 13.91, 22.50, 100.09, 107.70);
        put(m, "LB", 33.05, 34.69, 35.10, 36.62);
        put(m, "LK", 5.92, 9.84, 79.65, 81.88);
        put(m, "MM", 9.78, 28.55, 92.17, 101.17);
        put(m, "MN", 41.58, 52.15, 87.74, 119.93);
        put(m, "MO", 22.11, 22.22, 113.53, 113.60);
        put(m, "MV", -0.69, 7.11, 72.69, 73.76);
        putMulti(m, "MY",
                new Box(1.26, 6.73, 99.64, 104.30),   // Peninsular Malaysia
                new Box(0.85, 7.36, 109.54, 119.27)); // East Malaysia (Borneo)
        put(m, "NP", 26.35, 30.45, 80.06, 88.20);
        put(m, "OM", 16.65, 26.39, 52.00, 59.84);
        put(m, "PH", 4.59, 21.12, 116.93, 126.60);
        put(m, "PK", 23.69, 37.08, 60.87, 77.84);
        put(m, "PS", 31.22, 32.55, 34.22, 35.57);
        put(m, "QA", 24.47, 26.18, 50.75, 51.64);
        put(m, "SA", 16.38, 32.16, 34.57, 55.67);
        put(m, "SG", 1.16, 1.47, 103.60, 104.09);
        put(m, "SY", 32.31, 37.32, 35.73, 42.38);
        put(m, "TH", 5.61, 20.46, 97.34, 105.64);
        put(m, "TJ", 36.67, 41.04, 67.34, 75.15);
        put(m, "TL", -9.50, -8.13, 124.04, 127.34);
        put(m, "TM", 35.14, 42.80, 52.44, 66.68);
        put(m, "TR", 35.81, 42.11, 25.66, 44.82);
        put(m, "TW", 21.90, 25.30, 119.30, 122.01);
        put(m, "UZ", 37.18, 45.59, 56.00, 73.15);
        put(m, "VN", 8.56, 23.39, 102.14, 109.46);
        put(m, "YE", 12.11, 19.00, 42.55, 54.53);

        // Africa
        put(m, "AO", -18.04, -4.38, 11.68, 24.08);
        put(m, "BF", 9.40, 15.08, -5.52, 2.41);
        put(m, "BI", -4.47, -2.31, 29.00, 30.85);
        put(m, "BJ", 6.23, 12.42, 0.77, 3.85);
        put(m, "BW", -26.91, -17.78, 20.00, 29.37);
        put(m, "CD", -13.46, 5.39, 12.20, 31.31);
        put(m, "CF", 2.22, 11.00, 14.42, 27.46);
        put(m, "CG", -5.03, 3.70, 11.20, 18.65);
        put(m, "CI", 4.36, 10.74, -8.60, -2.49);
        put(m, "CM", 1.65, 13.08, 8.49, 16.19);
        put(m, "CV", 14.80, 17.20, -25.36, -22.66);
        put(m, "DJ", 10.91, 12.71, 41.77, 43.42);
        put(m, "DZ", 18.97, 37.09, -8.67, 11.99);
        put(m, "EG", 22.00, 31.67, 24.70, 36.89);
        put(m, "EH", 20.77, 27.67, -17.10, -8.67);
        put(m, "ER", 12.36, 18.00, 36.44, 43.14);
        put(m, "ET", 3.40, 14.89, 32.99, 47.99);
        put(m, "GA", -3.98, 2.32, 8.70, 14.50);
        put(m, "GH", 4.74, 11.17, -3.26, 1.20);
        put(m, "GM", 13.06, 13.83, -16.83, -13.80);
        put(m, "GN", 7.19, 12.68, -15.08, -7.64);
        put(m, "GQ", -1.47, 3.79, 5.62, 11.34);
        put(m, "GW", 10.86, 12.69, -16.72, -13.64);
        put(m, "KE", -4.68, 5.02, 33.91, 41.91);
        put(m, "KM", -12.42, -11.36, 43.23, 44.54);
        put(m, "LR", 4.35, 8.55, -11.49, -7.37);
        put(m, "LS", -30.68, -28.57, 27.01, 29.46);
        put(m, "LY", 19.50, 33.17, 9.39, 25.15);
        put(m, "MA", 27.66, 35.92, -13.17, -0.99);
        put(m, "MG", -25.61, -11.95, 43.22, 50.48);
        put(m, "ML", 10.16, 25.00, -12.24, 4.27);
        put(m, "MR", 14.72, 27.30, -17.07, -4.83);
        put(m, "MU", -20.53, -10.32, 56.51, 63.50);
        put(m, "MW", -17.13, -9.37, 32.67, 35.92);
        put(m, "MZ", -26.87, -10.47, 30.22, 40.84);
        put(m, "NA", -28.97, -16.96, 11.73, 25.26);
        put(m, "NE", 11.70, 23.52, 0.17, 15.99);
        put(m, "NG", 4.27, 13.89, 2.67, 14.68);
        put(m, "RE", -21.39, -20.87, 55.22, 55.84);
        put(m, "RW", -2.84, -1.05, 28.86, 30.90);
        put(m, "SC", -9.76, -4.28, 46.20, 56.30);
        put(m, "SD", 8.68, 22.23, 21.82, 38.61);
        put(m, "SH", -40.40, -7.88, -14.42, -5.63);
        put(m, "SL", 6.93, 10.00, -13.30, -10.27);
        put(m, "SN", 12.31, 16.69, -17.54, -11.36);
        put(m, "SO", -1.66, 11.99, 40.99, 51.41);
        put(m, "SS", 3.49, 12.24, 24.15, 35.95);
        put(m, "ST", 0.01, 1.70, 6.46, 7.46);
        put(m, "SZ", -27.32, -25.72, 30.79, 32.14);
        put(m, "TD", 7.44, 23.45, 13.47, 24.00);
        put(m, "TG", 6.11, 11.14, -0.15, 1.81);
        put(m, "TN", 30.24, 37.54, 7.52, 11.60);
        put(m, "TZ", -11.75, -0.99, 29.34, 40.44);
        put(m, "UG", -1.48, 4.23, 29.57, 35.04);
        put(m, "YT", -13.00, -12.64, 45.02, 45.30);
        put(m, "ZA", -34.84, -22.13, 16.45, 32.89);
        put(m, "ZM", -18.08, -8.20, 21.99, 33.71);
        put(m, "ZW", -22.42, -15.61, 25.24, 33.06);

        // Oceania & Antarctica
        put(m, "AS", -14.38, -11.05, -171.09, -168.14);
        put(m, "AU", -43.64, -10.69, 113.34, 153.64);
        put(m, "CK", -21.95, -8.95, -165.85, -157.31);
        putMulti(m, "FJ",
                new Box(-21.04, -12.48, 176.89, 180.00),
                new Box(-21.04, -15.72, -180.00, -178.00));
        put(m, "FM", 1.03, 10.09, 137.33, 163.04);
        put(m, "GU", 13.23, 13.66, 144.61, 144.96);
        putMulti(m, "KI",
                new Box(-3.00, 3.50, 169.52, 180.00),
                new Box(-11.45, 4.73, -180.00, -150.20));
        put(m, "MH", 4.57, 14.62, 160.80, 172.17);
        put(m, "MP", 14.11, 20.55, 144.89, 146.06);
        put(m, "NC", -22.70, -19.55, 163.56, 168.13);
        put(m, "NF", -29.07, -28.99, 167.91, 168.00);
        put(m, "NR", -0.56, -0.50, 166.90, 166.96);
        put(m, "NU", -19.16, -18.95, -169.95, -169.77);
        put(m, "NZ", -47.29, -34.39, 166.43, 178.58);
        put(m, "PF", -27.64, -7.89, -154.73, -134.93);
        put(m, "PG", -11.66, -1.32, 140.84, 155.97);
        put(m, "PN", -25.08, -23.91, -130.75, -124.78);
        put(m, "PW", 2.97, 8.10, 131.12, 134.72);
        put(m, "SB", -12.31, -5.00, 155.51, 170.20);
        put(m, "TK", -9.43, -8.53, -172.52, -171.18);
        put(m, "TO", -21.46, -15.56, -175.68, -173.90);
        put(m, "TV", -10.80, -5.64, 176.06, 179.86);
        put(m, "VU", -20.25, -13.07, 166.52, 170.24);
        put(m, "WF", -14.37, -13.18, -178.19, -176.12);
        put(m, "WS", -14.08, -13.43, -172.81, -171.40);
        put(m, "AQ", -90.00, -60.50, -180.00, 180.00);

        return Map.copyOf(m);
    }
}
