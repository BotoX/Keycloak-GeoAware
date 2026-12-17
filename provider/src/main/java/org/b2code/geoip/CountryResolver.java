package org.b2code.geoip;

import lombok.experimental.UtilityClass;

import java.util.Locale;

@UtilityClass
public class CountryResolver {

    public static String resolveName(String countryCode) {
        return resolveName(countryCode, Locale.ENGLISH);
    }

    public static String resolveName(String countryCode, Locale locale) {
        if (countryCode == null || countryCode.isBlank()) {
            return null;
        }
        String normalized = countryCode.trim().toUpperCase(Locale.ROOT);
        Locale effectiveLocale = locale != null ? locale : Locale.ENGLISH;
        String display = Locale.of("", normalized).getDisplayCountry(effectiveLocale);
        return display.isBlank() ? normalized : display;
    }
}
