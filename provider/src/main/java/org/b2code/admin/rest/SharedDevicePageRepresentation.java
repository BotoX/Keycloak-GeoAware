package org.b2code.admin.rest;

import java.util.List;

public record SharedDevicePageRepresentation(
        List<SharedDeviceRepresentation> items,
        Long total,
        boolean hasMore,
        int defaultMinUsers,
        String personAttribute
) {
}
