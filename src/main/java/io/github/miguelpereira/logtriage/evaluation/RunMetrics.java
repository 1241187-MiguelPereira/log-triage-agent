package io.github.miguelpereira.logtriage.evaluation;

import io.github.miguelpereira.logtriage.detection.ThreatClass;

import java.time.Duration;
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
        Optional<Duration> detectionDelay,
        boolean episodeMissed,
        boolean maliciousSuccessBeforeAction
) {
}
