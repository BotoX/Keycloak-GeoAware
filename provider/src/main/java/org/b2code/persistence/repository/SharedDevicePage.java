package org.b2code.persistence.repository;

import java.util.List;

public record SharedDevicePage(
        List<SharedDeviceSummary> items,
        Long total,
        boolean hasMore
) {
}
