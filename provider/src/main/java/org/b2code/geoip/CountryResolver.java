package org.b2code.geoip;

import lombok.experimental.UtilityClass;

import java.util.Locale;

@UtilityClass
public class CountryResolver {

    public static String resolveName(String countryCode) {
        if (countryCode == null || countryCode.isBlank()) {
            return null;
        }
        String normalized = countryCode.trim().toUpperCase(Locale.ROOT);
        String display = Locale.of("", normalized).getDisplayCountry(Locale.ENGLISH);
        return display.isBlank() ? normalized : display;
    }
}
