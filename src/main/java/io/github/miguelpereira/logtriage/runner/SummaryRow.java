package io.github.miguelpereira.logtriage.runner;

public record SummaryRow(
        String scenarioId,
        String policyName,
        int runsCount,
        double collateralRateMean,
        double collateralRateStd,
        double affectedUsersMean,
        double affectedUsersStd,
        double attackerAfterActionMean,
        double attackerAfterActionStd,
        double detectionDelayMsMean,
        double detectionDelayMsStd,
        int missedEpisodes,
        int maliciousSuccessEpisodes
) {
}
