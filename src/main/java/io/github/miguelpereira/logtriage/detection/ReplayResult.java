package io.github.miguelpereira.logtriage.detection;

import java.util.List;

public record ReplayResult(
        List<PolicyAction> actions,
        List<StepOutcome> stepOutcomes
) {
    public ReplayResult {
        actions = List.copyOf(actions);
        stepOutcomes = List.copyOf(stepOutcomes);
    }

    public ThreatClass highestPriorityClass() {
        ThreatClass highest = ThreatClass.NORMAL;
        for (StepOutcome outcome : stepOutcomes) {
            if (outcome.classification().isHigherPriorityThan(highest)) {
                highest = outcome.classification();
            }
        }
        return highest;
    }
}