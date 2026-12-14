package io.github.miguelpereira.logtriage.evaluation;

import java.time.Instant;

public record TruthRecord(
        Instant timestamp,
        String actor,
        ActorType actorType,
        String scenarioId,
        String clientContainer,
        String publicIp,
        String account,
        String intendedOutcome,
        String observedOutcome,
        int promptAttempts
) {
    public boolean isBenign() {
        return actorType == ActorType.BENIGN;
    }

    public boolean isAttacker() {
        return actorType == ActorType.ATTACKER;
    }

    public boolean isObservedSuccess() {
        return "SUCCESS".equalsIgnoreCase(observedOutcome)
                || "ACCEPTED".equalsIgnoreCase(observedOutcome);
    }
}
