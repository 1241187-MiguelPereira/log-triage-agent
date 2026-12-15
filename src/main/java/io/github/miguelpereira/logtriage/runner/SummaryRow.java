package io.github.miguelpereira.logtriage.runner;

import java.util.OptionalDouble;

public record SummaryRow(
        String scenarioId,
        String configId,
        String policyName,
        int runsCount,
        double collateralRateMean,
        OptionalDouble collateralRateStd,
        double affectedUsersMean,
        OptionalDouble affectedUsersStd,
        double attackerAfterActionMean,
        OptionalDouble attackerAfterActionStd,
        double attackerUnblockedAfterActionMean,
        OptionalDouble attackerUnblockedAfterActionStd,
        int detectedEpisodes,
        OptionalDouble detectionDelayMsMean,
        OptionalDouble detectionDelayMsStd,
        int missedEpisodes,
        int maliciousSuccessEpisodes
) {
}