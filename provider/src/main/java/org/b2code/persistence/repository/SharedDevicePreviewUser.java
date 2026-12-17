package org.b2code.persistence.repository;

/**
 * Compact preview of one distinct person (represented by their most recently active account)
 * for inline display in the Shared Devices table.
 */
public record SharedDevicePreviewUser(
        String userId,
        String username,
        int accountCount
) {
}
