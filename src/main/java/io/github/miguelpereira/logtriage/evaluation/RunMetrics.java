package io.github.miguelpereira.logtriage.evaluation;

import io.github.miguelpereira.logtriage.detection.ThreatClass;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

public record RunMetrics(
        String scenarioId,
        ThreatClass expectedClass,
        ThreatClass predictedClass,
        int benignAttemptsTotal,
        int benignAttemptsBlocked,
        double collateralDamageRate,
        int distinctBenignUsersAffected,
        int attackerAttemptsTotal,
        int attackerAttemptsAfterFirstAction,
        int attackerAttemptsBlockedAfterAction,
        int attackerAttemptsUnblockedAfterAction,
        Optional<Duration> detectionDelay,
        Optional<Instant> firstRelevantActionTimestamp,
        boolean episodeMissed,
        boolean maliciousSuccessBeforeAction
) {
}