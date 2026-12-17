package org.b2code.admin.rest;

import java.util.List;

public record LoginRecordPageRepresentation(
        List<LoginRecordRepresentation> items,
        Long total,
        boolean hasMore
) {
}
