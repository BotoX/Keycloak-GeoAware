package org.b2code.admin.ui;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class GeoAwareUserTabProviderFactoryTest {

    @Test
    void exposesDeclarativeUiUserTabMetadata() {
        GeoAwareUserTabProviderFactory factory = new GeoAwareUserTabProviderFactory();

        assertEquals("geoaware", factory.getId());
        assertEquals("/:realm/users/:id/:tab", factory.getPath());
        assertEquals(Map.of("tab", "geoaware"), factory.getParams());
        assertTrue(factory.getConfigProperties().isEmpty());

        Map<String, Object> metadata = factory.getTypeMetadata();
        assertEquals("/:realm/users/:id/:tab", metadata.get("path"));
        assertEquals(Map.of("tab", "geoaware"), metadata.get("params"));
    }

    @Test
    void exposesDeclarativeUiRealmPageMetadata() {
        GeoAwareRealmPageProviderFactory factory = new GeoAwareRealmPageProviderFactory();

        assertEquals("geoaware", factory.getId());
        assertNotNull(factory.getHelpText());
        assertFalse(factory.getHelpText().isBlank());
        assertTrue(factory.getConfigProperties().isEmpty());
    }
}
