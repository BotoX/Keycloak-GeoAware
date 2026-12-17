package org.b2code.persistence.repository;

/**
 * Result of evaluating a browser's distinct-person count right before recording a new login.
 *
 * @param previousDistinctPersons distinct non-ignored people already recorded on this browser
 * @param currentDistinctPersons  distinct non-ignored people including the currently logging-in user
 */
public record SharedDeviceEvaluation(
        int previousDistinctPersons,
        int currentDistinctPersons
) {
    public static final SharedDeviceEvaluation NONE = new SharedDeviceEvaluation(0, 0);

    public boolean isShared(int threshold) {
        return threshold > 0 && currentDistinctPersons >= threshold;
    }

    public boolean crossedThreshold(int threshold) {
        return threshold > 0 && previousDistinctPersons < threshold && currentDistinctPersons >= threshold;
    }
}
